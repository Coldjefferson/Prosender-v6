#!/usr/bin/env python3
"""
InboxHit SMTP connector (with Resend HTTPS API bridge for Render)
================================================================

A small HTTPS API that lets the InboxHit web app verify SMTP credentials and send
email. Browsers cannot speak SMTP, so this service does it on their behalf.
Includes an automatic HTTPS bridge for Resend so free cloud hosts that block
outbound SMTP ports (like Render) can still verify and send via Resend.
"""
from __future__ import annotations

import base64
import binascii
import hmac
import ipaddress
import json
import logging
import mimetypes
import os
import re
import smtplib
import socket
import ssl
import threading
import time
import urllib.error
import urllib.request
from collections import defaultdict, deque
from contextlib import contextmanager
from email.message import EmailMessage
from email.utils import formatdate, make_msgid, parseaddr
from typing import Literal

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

VERSION = "1.1.0"
log = logging.getLogger("inboxhit.connector")
logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)s %(message)s")

# ----------------------------------------------------------------------------
# Settings (environment variables)
# ----------------------------------------------------------------------------
TOKEN = os.getenv("INBOXHIT_RELAY_TOKEN", "")  # optional shared secret
ORIGINS = [o.strip() for o in os.getenv("INBOXHIT_ALLOWED_ORIGINS", "*").split(",") if o.strip()]
RATE_LIMIT = int(os.getenv("INBOXHIT_RATE_LIMIT", "30"))  # requests per minute, per client IP
MAX_BODY_BYTES = int(os.getenv("INBOXHIT_MAX_BODY_MB", "8")) * 1024 * 1024
MAX_CONCURRENT = int(os.getenv("INBOXHIT_MAX_CONCURRENT", "16"))
EHLO_NAME = os.getenv("INBOXHIT_EHLO_NAME", "inboxhit-connector")
MAX_ATTACHMENT_BYTES = 5 * 1024 * 1024
MAX_RECIPIENTS = 50
SMTP_TIMEOUT = 20
ALLOWED_PORTS = {25, 465, 587, 2525}
HOST_RE = re.compile(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?")
ADDRESS_RE = re.compile(r"[^\s@<>(),;:\\\"\[\]]+@[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?\.[A-Za-z]{2,}")

# Development switches only. Never enable these on a public deployment.
ALLOW_PRIVATE = os.getenv("INBOXHIT_ALLOW_PRIVATE") == "1"
ALLOW_INSECURE = os.getenv("INBOXHIT_ALLOW_INSECURE") == "1"


# ----------------------------------------------------------------------------
# Request models
# ----------------------------------------------------------------------------
class Smtp(BaseModel):
    host: str = Field(min_length=3, max_length=253)
    port: int = Field(ge=1, le=65535)
    security: Literal["STARTTLS", "SSL/TLS", "None"] = "STARTTLS"
    username: str = Field(min_length=1, max_length=320)
    password: str = Field(min_length=1, max_length=512)


class Attachment(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    data: str  # base64


class SendRequest(Smtp):
    model_config = ConfigDict(populate_by_name=True)
    sender: str = Field(alias="from", min_length=3, max_length=400)
    to: list[str] = Field(min_length=1, max_length=MAX_RECIPIENTS)
    cc: list[str] = Field(default_factory=list, max_length=MAX_RECIPIENTS)
    bcc: list[str] = Field(default_factory=list, max_length=MAX_RECIPIENTS)
    subject: str = Field(max_length=998)
    body: str = Field(max_length=2_000_000)
    attachments: list[Attachment] = Field(default_factory=list, max_length=10)


class ApiError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


# ----------------------------------------------------------------------------
# Abuse protection: rate limit, access token, concurrency cap
# ----------------------------------------------------------------------------
_hits: dict[str, deque] = defaultdict(deque)
_hits_lock = threading.Lock()
_slots = threading.BoundedSemaphore(MAX_CONCURRENT)


def rate_limited(client: str) -> bool:
    now = time.monotonic()
    with _hits_lock:
        if len(_hits) > 10_000:  # forget idle clients
            for key in [k for k, q in _hits.items() if not q or now - q[-1] > 60]:
                del _hits[key]
        window = _hits[client]
        while window and now - window[0] > 60:
            window.popleft()
        if len(window) >= RATE_LIMIT:
            return True
        window.append(now)
        return False


def guard(request: Request) -> None:
    client = request.client.host if request.client else "unknown"
    if rate_limited(client):
        raise ApiError(429, "Too many requests. Please wait a minute and try again.")
    if TOKEN:
        supplied = request.headers.get("authorization", "")
        if not hmac.compare_digest(supplied.encode(), f"Bearer {TOKEN}".encode()):
            raise ApiError(401, "The connector access token is missing or incorrect.")


# ----------------------------------------------------------------------------
# Resend HTTPS API Bridge (bypasses Render blocked SMTP ports)
# ----------------------------------------------------------------------------
def is_resend(host: str) -> bool:
    cleaned = host.strip().lower().removeprefix("https://").removeprefix("http://").rstrip("/")
    return cleaned in {"smtp.resend.com", "api.resend.com", "resend.com"}


def verify_resend(api_key: str) -> None:
    req = urllib.request.Request(
        "https://api.resend.com/domains",
        headers={
            "Authorization": f"Bearer {api_key.strip()}",
            "User-Agent": "InboxHit-Connector/1.1",
        },
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            if resp.status >= 400:
                raise ApiError(401, "Resend rejected the API key.")
    except urllib.error.HTTPError as e:
        if e.code in (401, 403):
            raise ApiError(401, "Invalid Resend API key. Check that you pasted the full re_... key.") from None
        raise ApiError(502, f"Resend API error ({e.code}).") from None
    except Exception as e:
        raise ApiError(502, f"Could not reach Resend API: {e}") from None


def send_via_resend(body: SendRequest, sender: str, to: list[str], cc: list[str], bcc: list[str]) -> str:
    payload: dict = {
        "from": body.sender,
        "to": to,
        "subject": body.subject,
        "text": body.body,
    }
    if cc:
        payload["cc"] = cc
    if bcc:
        payload["bcc"] = bcc
    if body.attachments:
        payload["attachments"] = [
            {
                "filename": re.sub(r"[\x00-\x1f\\/]", "_", item.name)[:200],
                "content": item.data,
            }
            for item in body.attachments
        ]

    req = urllib.request.Request(
        "https://api.resend.com/emails",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {body.password.strip()}",
            "Content-Type": "application/json",
            "User-Agent": "InboxHit-Connector/1.1",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            return data.get("id", make_msgid(domain=sender.split("@", 1)[1]))
    except urllib.error.HTTPError as e:
        err_body = e.read().decode("utf-8", "replace")
        try:
            msg = json.loads(err_body).get("message", err_body)
        except Exception:
            msg = err_body
        raise ApiError(e.code if 400 <= e.code < 500 else 502, f"Resend error: {msg[:200]}") from None
    except Exception as e:
        raise ApiError(502, f"Could not send via Resend API: {e}") from None


# ----------------------------------------------------------------------------
# SMTP connection (SSRF-safe: only public addresses, pinned after DNS lookup)
# ----------------------------------------------------------------------------
def resolve_public(host: str) -> str:
    """Resolve once and return a public IP, so DNS cannot be swapped afterwards."""
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror:
        raise ApiError(422, f"Could not find {host}. Check the SMTP host name.") from None
    addresses = []
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        if not ALLOW_PRIVATE and not ip.is_global:
            raise ApiError(422, "That SMTP host points to a private or reserved address, which is not allowed.")
        addresses.append(ip)
    addresses.sort(key=lambda a: a.version)  # prefer IPv4
    return str(addresses[0])


class PinnedSMTP(smtplib.SMTP):
    """Connects to a pre-validated IP while keeping the host name for TLS checks."""

    def __init__(self, host: str, ip: str, port: int, **kwargs):
        self._ip = ip
        super().__init__(host, port, **kwargs)

    def _get_socket(self, host, port, timeout):
        return socket.create_connection((self._ip, port), timeout, self.source_address)


class PinnedSMTPSSL(smtplib.SMTP_SSL):
    def __init__(self, host: str, ip: str, port: int, **kwargs):
        self._ip = ip
        super().__init__(host, port, **kwargs)

    def _get_socket(self, host, port, timeout):
        raw = socket.create_connection((self._ip, port), timeout, self.source_address)
        return self.context.wrap_socket(raw, server_hostname=self._host)


def open_smtp(c: Smtp) -> smtplib.SMTP:
    host = c.host.strip().lower()
    if not HOST_RE.fullmatch(host):
        raise ApiError(422, "That SMTP host name is not valid.")
    if c.port not in ALLOWED_PORTS:
        raise ApiError(422, f"Port {c.port} is not allowed. Use 587 (STARTTLS), 465 (SSL/TLS), 2525 or 25.")
    if c.security == "None" and not ALLOW_INSECURE:
        raise ApiError(422, "Unencrypted SMTP is disabled. Use STARTTLS or SSL/TLS.")

    ip = resolve_public(host)
    context = ssl.create_default_context()
    options = {"local_hostname": EHLO_NAME, "timeout": SMTP_TIMEOUT}
    if c.security == "SSL/TLS":
        smtp: smtplib.SMTP = PinnedSMTPSSL(host, ip, c.port, context=context, **options)
    else:
        smtp = PinnedSMTP(host, ip, c.port, **options)
    try:
        if c.security == "STARTTLS":
            smtp.ehlo()
            if not smtp.has_extn("starttls"):
                raise ApiError(422, "This server does not offer STARTTLS on that port. Try SSL/TLS on port 465.")
            smtp.starttls(context=context)
            smtp.ehlo()
        try:
            smtp.login(c.username, c.password)
        except smtplib.SMTPServerDisconnected:
            raise ApiError(
                401,
                "The SMTP server closed the connection while signing in. This usually means the username "
                "or app password is incorrect, or the provider blocked the sign-in. Check them and try again.",
            ) from None
    except BaseException:
        smtp.close()
        raise
    return smtp


def server_text(exc: Exception) -> str:
    raw = getattr(exc, "smtp_error", b"") or str(exc).encode()
    return raw.decode("utf-8", "replace").strip()[:200] if isinstance(raw, bytes) else str(raw)[:200]


def explain(exc: Exception) -> ApiError:
    if isinstance(exc, smtplib.SMTPAuthenticationError):
        return ApiError(401, f"The SMTP server rejected the username or password. {server_text(exc)}")
    if isinstance(exc, smtplib.SMTPRecipientsRefused):
        return ApiError(422, "The SMTP server refused the recipient address(es).")
    if isinstance(exc, smtplib.SMTPSenderRefused):
        return ApiError(422, f"The SMTP server refused the sender address. {server_text(exc)}")
    if isinstance(exc, smtplib.SMTPNotSupportedError):
        return ApiError(422, f"The SMTP server does not support this login method. {server_text(exc)}")
    if isinstance(exc, UnicodeError):
        return ApiError(422, "The username and password must use standard characters.")
    if isinstance(exc, ssl.SSLError):
        return ApiError(502, "The secure connection failed. Check the port and the security setting (STARTTLS vs SSL/TLS).")
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return ApiError(504, "The SMTP server did not respond in time.")
    if isinstance(exc, (OSError, smtplib.SMTPServerDisconnected, smtplib.SMTPConnectError)):
        return ApiError(502, "Could not connect to the SMTP server. Check the host name and port.")
    if isinstance(exc, smtplib.SMTPException):
        return ApiError(502, f"SMTP error: {server_text(exc)}")
    log.exception("Unexpected error")
    return ApiError(500, "Unexpected connector error.")


@contextmanager
def connection(c: Smtp):
    if not _slots.acquire(blocking=False):
        raise ApiError(503, "The connector is busy. Please try again in a moment.")
    smtp = None
    try:
        smtp = open_smtp(c)
        yield smtp
    except ApiError:
        raise
    except Exception as exc:
        raise explain(exc) from None
    finally:
        _slots.release()
        if smtp is not None:
            try:
                smtp.quit()
            except Exception:
                smtp.close()


# ----------------------------------------------------------------------------
# Application
# ----------------------------------------------------------------------------
app = FastAPI(title="InboxHit connector", version=VERSION, docs_url=None, redoc_url=None, openapi_url=None)


@app.middleware("http")
async def limit_body(request: Request, call_next):
    if request.method == "POST":
        length = request.headers.get("content-length", "")
        if not length.isdigit():
            return JSONResponse({"ok": False, "error": "A Content-Length header is required."}, status_code=411)
        if int(length) > MAX_BODY_BYTES:
            return JSONResponse({"ok": False, "error": "That request is too large."}, status_code=413)
    return await call_next(request)


# Added last so it is the outermost layer and also covers error responses.
app.add_middleware(
    CORSMiddleware,
    allow_origins=ORIGINS,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
    max_age=600,
)


@app.exception_handler(ApiError)
async def api_error(_: Request, exc: ApiError):
    return JSONResponse({"ok": False, "error": exc.message}, status_code=exc.status)


@app.exception_handler(RequestValidationError)
async def invalid_request(_: Request, exc: RequestValidationError):
    errors = exc.errors()
    first = errors[0] if errors else {}
    where = ".".join(str(p) for p in first.get("loc", []) if p != "body")
    return JSONResponse({"ok": False, "error": f"Invalid request ({where}): {first.get('msg', 'bad value')}"}, status_code=422)


@app.get("/")
@app.get("/health")
def health():
    return {"ok": True, "service": "inboxhit-connector", "version": VERSION, "tokenRequired": bool(TOKEN)}


@app.post("/verify")
def verify(body: Smtp, request: Request):
    guard(request)
    if is_resend(body.host):
        verify_resend(body.password)
        log.info("verify ok via Resend HTTPS API")
        return {"ok": True, "message": "Signed in to Resend"}

    with connection(body) as smtp:
        smtp.noop()
    log.info("verify ok host=%s port=%s", body.host, body.port)
    return {"ok": True, "message": f"Signed in to {body.host}"}


def clean_address(value: str, label: str) -> str:
    _, address = parseaddr(value)
    if "\r" in value or "\n" in value or not ADDRESS_RE.fullmatch(address.strip()):
        raise ApiError(422, f"{label} is not a valid email address: {value[:80]!r}")
    return address.strip()


@app.post("/send")
def send(body: SendRequest, request: Request):
    guard(request)
    to = [clean_address(a, "Recipient") for a in body.to]
    cc = [clean_address(a, "Cc recipient") for a in body.cc]
    bcc = [clean_address(a, "Bcc recipient") for a in body.bcc]
    recipients = to + cc + bcc
    if len(recipients) > MAX_RECIPIENTS:
        raise ApiError(422, f"A message can have at most {MAX_RECIPIENTS} recipients.")
    for label, value in (("From", body.sender), ("Subject", body.subject)):
        if "\r" in value or "\n" in value:
            raise ApiError(422, f"{label} must be a single line.")
    sender = clean_address(parseaddr(body.sender)[1], "Sender")

    total = 0
    for item in body.attachments:
        try:
            raw = base64.b64decode(item.data, validate=True)
        except (binascii.Error, ValueError):
            raise ApiError(422, f"Attachment {item.name[:60]!r} is not valid base64.") from None
        total += len(raw)
        if total > MAX_ATTACHMENT_BYTES:
            raise ApiError(413, "Attachments are limited to 5 MB per message.")

    if is_resend(body.host):
        msg_id = send_via_resend(body, sender, to, cc, bcc)
        log.info("sent via Resend HTTPS API recipients=%d", len(recipients))
        return {"ok": True, "messageId": msg_id, "recipients": len(recipients)}

    message = EmailMessage()
    try:
        message["From"] = body.sender
        message["To"] = ", ".join(to)
        if cc:
            message["Cc"] = ", ".join(cc)
        message["Subject"] = body.subject
    except ValueError:
        raise ApiError(422, "The message headers are not valid.") from None
    message["Date"] = formatdate(localtime=True)
    message["Message-ID"] = make_msgid(domain=sender.split("@", 1)[1])
    message.set_content(body.body)

    for item in body.attachments:
        raw = base64.b64decode(item.data, validate=True)
        name = re.sub(r"[\x00-\x1f\\/]", "_", item.name)[:200]
        maintype, _, subtype = (mimetypes.guess_type(name)[0] or "application/octet-stream").partition("/")
        message.add_attachment(raw, maintype=maintype, subtype=subtype or "octet-stream", filename=name)

    with connection(body) as smtp:
        smtp.send_message(message, from_addr=sender, to_addrs=recipients)
    log.info("sent host=%s port=%s recipients=%d", body.host, body.port, len(recipients))
    return {"ok": True, "messageId": message["Message-ID"], "recipients": len(recipients)}


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=int(os.getenv("PORT", "8765")))
