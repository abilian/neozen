"""Pre-built email templates for NeoZen notifications.

These templates produce `EmailMessage` instances ready to send via
any `EmailSenderProtocol` implementation. Each template has both
plain text and HTML versions.

Their text comes from a `Translator`, `builtin_translator` by default
(English and French), in the `locale` given; an unknown locale falls back
to English. For another language or wording, pass a translator of your
own, or add a catalog: `builtin_translator.merge_catalog("de", ...)`.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from html import escape

from neozen.core.email.base import EmailMessage
from neozen.core.i18n import Translator, builtin_translator


@dataclass(frozen=True)
class _Link:
    """A paragraph that is a link: the bare URL in the text version."""

    url: str
    label: str


@dataclass(frozen=True)
class _Code:
    """A paragraph that is a code to type, shown large in HTML."""

    code: str


type _Paragraph = str | _Link | _Code


def _message(to: str, subject: str, paragraphs: list[_Paragraph]) -> EmailMessage:
    text: list[str] = []
    html: list[str] = []
    for paragraph in paragraphs:
        match paragraph:
            case _Link(url, label):
                text.append(url)
                html.append(f'<p><a href="{escape(url)}">{escape(label)}</a></p>')
            case _Code(code):
                text.append(f"    {code}")
                html.append(
                    '<p style="font-size: 24px; font-weight: bold; '
                    f'letter-spacing: 4px;">{escape(code)}</p>'
                )
            case str():
                text.append(paragraph)
                html.append(f"<p>{escape(paragraph)}</p>")
    return EmailMessage(
        to=to,
        subject=subject,
        body_text="\n\n".join(text),
        body_html="".join(html),
    )


def _strings(translator: Translator, locale: str) -> Callable[..., str]:
    """`t("password_reset.intro", **values)`: the email strings in `locale`."""

    def t(key: str, **values: object) -> str:
        return translator.gettext(f"email.{key}", locale=locale, **values)

    return t


def _minutes(t: Callable[..., str], lifetime: timedelta) -> str:
    count = int(lifetime.total_seconds() // 60)
    return t("minute") if count == 1 else t("minutes", minutes=count)


def _expiry_text(expires_at: datetime) -> str:
    return expires_at.strftime("%Y-%m-%d %H:%M UTC")


def password_reset_email(
    *,
    to: str,
    reset_url: str,
    expires_at: datetime,
    app_name: str = "NeoZen",
    locale: str = "en",
    translator: Translator = builtin_translator,
) -> EmailMessage:
    """Build a password reset email.

    Args:
        to: Recipient email.
        reset_url: Full URL containing the reset token.
        expires_at: Token expiration timestamp.
        app_name: Application name for the subject line.
        locale: The language of the email ("en", "fr"); every template
            takes it, and `translator`.
        translator: Where the text comes from.
    """
    t = _strings(translator, locale)
    return _message(
        to,
        t("password_reset.subject", app_name=app_name),
        [
            t("greeting"),
            t("password_reset.intro"),
            t("password_reset.cta"),
            _Link(reset_url, t("password_reset.button")),
            t("link_expiry", expiry=_expiry_text(expires_at)),
            t("ignore"),
        ],
    )


def email_verification_email(
    *,
    to: str,
    verify_url: str,
    expires_at: datetime,
    app_name: str = "NeoZen",
    locale: str = "en",
    translator: Translator = builtin_translator,
) -> EmailMessage:
    """Build an email verification message."""
    t = _strings(translator, locale)
    return _message(
        to,
        t("verification.subject", app_name=app_name),
        [
            t("verification.welcome", app_name=app_name),
            t("verification.cta"),
            _Link(verify_url, t("verification.button")),
            t("link_expiry", expiry=_expiry_text(expires_at)),
        ],
    )


def email_change_email(
    *,
    to: str,
    confirm_url: str,
    expires_at: datetime,
    app_name: str = "NeoZen",
    locale: str = "en",
    translator: Translator = builtin_translator,
) -> EmailMessage:
    """Build the link that confirms a new address, sent to that address."""
    t = _strings(translator, locale)
    return _message(
        to,
        t("change.subject", app_name=app_name),
        [
            t("greeting"),
            t("change.intro", app_name=app_name),
            t("change.cta"),
            _Link(confirm_url, t("change.button")),
            t("link_expiry", expiry=_expiry_text(expires_at)),
            t("ignore"),
        ],
    )


def email_changed_email(
    *,
    to: str,
    new_email: str,
    app_name: str = "NeoZen",
    locale: str = "en",
    translator: Translator = builtin_translator,
) -> EmailMessage:
    """Tell the old address that the account moved to `new_email`."""
    t = _strings(translator, locale)
    return _message(
        to,
        t("changed.subject", app_name=app_name),
        [
            t("greeting"),
            t("changed.body", app_name=app_name, new_email=new_email),
            t("changed.advice"),
        ],
    )


def magic_link_email(
    *,
    to: str,
    link_url: str,
    lifetime: timedelta,
    locale: str = "en",
    translator: Translator = builtin_translator,
) -> EmailMessage:
    """Build a sign-in link email."""
    t = _strings(translator, locale)
    return _message(
        to,
        t("magic_link.subject"),
        [
            t("magic_link.cta"),
            _Link(link_url, t("magic_link.button")),
            t("magic_link.expiry", lifetime=_minutes(t, lifetime)),
            t("ignore"),
        ],
    )


def email_otp_email(
    *,
    to: str,
    code: str,
    lifetime: timedelta,
    app_name: str = "NeoZen",
    locale: str = "en",
    translator: Translator = builtin_translator,
) -> EmailMessage:
    """Build an email containing a one-time password code."""
    t = _strings(translator, locale)
    return _message(
        to,
        t("otp.subject", app_name=app_name, code=code),
        [
            t("otp.intro", app_name=app_name),
            _Code(code),
            t("otp.expiry", lifetime=_minutes(t, lifetime)),
            t("ignore"),
        ],
    )


def account_lockout_email(
    *,
    to: str,
    locked_until: datetime,
    failed_attempts: int,
    ip_address: str | None = None,
    app_name: str = "NeoZen",
    locale: str = "en",
    translator: Translator = builtin_translator,
) -> EmailMessage:
    """Notify a user that their account has been locked."""
    t = _strings(translator, locale)
    paragraphs: list[_Paragraph] = [
        t("greeting"),
        t("lockout.body", app_name=app_name, failed_attempts=failed_attempts),
        t("lockout.until", until=_expiry_text(locked_until)),
    ]
    if ip_address:
        paragraphs.append(t("lockout.ip", ip_address=ip_address))
    paragraphs.append(t("lockout.advice"))
    return _message(to, t("lockout.subject", app_name=app_name), paragraphs)


def compromised_password_email(
    *,
    to: str,
    app_name: str = "NeoZen",
    locale: str = "en",
    translator: Translator = builtin_translator,
) -> EmailMessage:
    """Alert a user that their password was found in a breach.

    Sent when a `check_breached` policy detects the password in a
    known breach database (e.g., Have I Been Pwned).
    """
    t = _strings(translator, locale)
    return _message(
        to,
        t("compromised.subject", app_name=app_name),
        [
            t("greeting"),
            t("compromised.body", app_name=app_name),
            t("compromised.action"),
        ],
    )


__all__ = [
    "account_lockout_email",
    "compromised_password_email",
    "email_change_email",
    "email_changed_email",
    "email_otp_email",
    "email_verification_email",
    "magic_link_email",
    "password_reset_email",
]
