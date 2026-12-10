"""Optional notifications. Nothing here may block or fail the action that triggered it."""

import base64
import logging
import urllib.parse
import urllib.request
from io import BytesIO

import qrcode
from django.conf import settings
from django.core.mail import EmailMultiAlternatives
from django.template.loader import render_to_string

logger = logging.getLogger(__name__)


def qr_png(value: str) -> bytes:
    buf = BytesIO()
    qrcode.make(value, box_size=10, border=2).save(buf, format="PNG")
    return buf.getvalue()


def pass_url(token: str) -> str:
    return f"{settings.FRONTEND_URL}/pass/{token}"


def email_enabled() -> bool:
    return settings.EMAIL_BACKEND != "django.core.mail.backends.console.EmailBackend"


def sms_enabled() -> bool:
    return bool(settings.TWILIO_ACCOUNT_SID and settings.TWILIO_AUTH_TOKEN and settings.TWILIO_PHONE_NUMBER)


def send_email(to: str, subject: str, template: str, context: dict, attachments=()) -> bool:
    if not to:
        return False
    try:
        html = render_to_string(template, {"app_name": settings.APP_NAME, "logo_url": settings.APP_LOGO_URL, **context})
        msg = EmailMultiAlternatives(subject, context.get("plain", subject), settings.DEFAULT_FROM_EMAIL, [to])
        msg.attach_alternative(html, "text/html")
        for name, content, mime in attachments:
            msg.attach(name, content, mime)
        msg.send()
        return email_enabled()
    except Exception:  # noqa: BLE001 - notifications must never break the request
        logger.exception("Email to %s failed", to)
        return False


def send_sms(to: str, body: str) -> bool:
    if not (to and sms_enabled()):
        return False
    try:
        sid = settings.TWILIO_ACCOUNT_SID
        req = urllib.request.Request(
            f"https://api.twilio.com/2010-04-01/Accounts/{sid}/Messages.json",
            data=urllib.parse.urlencode({"To": to, "From": settings.TWILIO_PHONE_NUMBER, "Body": body}).encode(),
            headers={"Authorization": "Basic " + base64.b64encode(f"{sid}:{settings.TWILIO_AUTH_TOKEN}".encode()).decode()},
        )
        urllib.request.urlopen(req, timeout=10).close()
        return True
    except Exception:  # noqa: BLE001
        logger.exception("SMS to %s failed", to)
        return False


def notify_guest(guest) -> dict:
    """Send the guest their pass. Returns which channels actually delivered."""
    url = pass_url(guest.token)
    host = guest.invited_by.full_name
    emailed = send_email(
        guest.email,
        f"Your visitor pass for {guest.visit_date:%a %d %b}",
        "guest_invite_email.html",
        {"guest": guest, "host": host, "pass_url": url,
         "plain": f"Hello {guest.full_name}, {host} has invited you on {guest.visit_date:%d %b %Y}. Pass: {url} (code {guest.token})"},
        attachments=[(f"pass-{guest.token}.png", qr_png(guest.token), "image/png")],
    )
    texted = send_sms(guest.phone, f"{settings.APP_NAME}: {host} invited you on {guest.visit_date:%d %b}. "
                                   f"Show code {guest.token} at the gate or open {url}")
    return {"email": emailed, "sms": texted, "pass_url": url}
