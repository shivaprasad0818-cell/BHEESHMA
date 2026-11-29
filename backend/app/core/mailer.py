"""SMTP mailer. Raises ConfigurationError when SMTP is not configured rather
than pretending a message was sent."""
from __future__ import annotations

import smtplib
from email.message import EmailMessage

from app.core.config import ConfigurationError, get_settings


def ensure_configured() -> None:
    s = get_settings()
    if not (s.smtp_host and s.smtp_from):
        raise ConfigurationError(
            "Email is not configured. Set SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASSWORD "
            "and SMTP_FROM in the environment."
        )


def send_email(to: str, subject: str, body: str) -> None:
    ensure_configured()
    s = get_settings()
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = s.smtp_from, to, subject
    msg.set_content(body)
    with smtplib.SMTP(s.smtp_host, s.smtp_port, timeout=15) as smtp:
        smtp.starttls()
        if s.smtp_user:
            smtp.login(s.smtp_user, s.smtp_password)
        smtp.send_message(msg)
