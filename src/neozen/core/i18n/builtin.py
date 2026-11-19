"""Built-in translation catalogs for NeoZen.

Provides English and French translations of the strings used by
`neozen.core.email.templates` and a few other user-facing messages.

Application code can extend this translator with additional locales:

    from neozen.core.i18n import builtin_translator, Catalog

    builtin_translator.add_catalog("de", Catalog({
        "email.password_reset.subject": "Setzen Sie Ihr {app_name}-Passwort zur\u00fccksetzen",
        # ...
    }))
"""

from __future__ import annotations

from neozen.core.i18n.translator import Catalog, Translator

# Message IDs follow a dotted hierarchy:
#   email.<template>.<part>
#   error.<code>
EN_MESSAGES: dict[str, str] = {
    # Shared by the emails
    "email.greeting": "Hello,",
    "email.link_expiry": "This link expires at {expiry}.",
    "email.ignore": "If you didn't request this, you can safely ignore this email.",
    "email.minute": "1 minute",
    "email.minutes": "{minutes} minutes",
    # Password reset email
    "email.password_reset.subject": "Reset your {app_name} password",
    "email.password_reset.intro": "We received a request to reset your password.",
    "email.password_reset.cta": "Click this link to set a new password:",
    "email.password_reset.button": "Reset your password",
    # Email verification
    "email.verification.subject": "Verify your {app_name} email",
    "email.verification.welcome": "Welcome to {app_name}!",
    "email.verification.cta": (
        "Please verify your email address by clicking this link:"
    ),
    "email.verification.button": "Verify email",
    # Email change
    "email.change.subject": "Confirm your new {app_name} email",
    "email.change.intro": (
        "Someone asked to use this address for their {app_name} account."
    ),
    "email.change.cta": "Click this link to confirm it:",
    "email.change.button": "Confirm this address",
    "email.changed.subject": "Your {app_name} email was changed",
    "email.changed.body": (
        "The email address of your {app_name} account was changed to {new_email}."
    ),
    "email.changed.advice": "If you didn't do this, contact us right away.",
    # Magic link
    "email.magic_link.subject": "Sign in to your account",
    "email.magic_link.cta": "Click this link to sign in:",
    "email.magic_link.button": "Sign in",
    "email.magic_link.expiry": "This link expires in {lifetime}.",
    # OTP code
    "email.otp.subject": "{app_name} verification code: {code}",
    "email.otp.intro": "Your {app_name} verification code is:",
    "email.otp.expiry": "This code expires in {lifetime}.",
    # Account lockout
    "email.lockout.subject": "{app_name} account locked",
    "email.lockout.body": (
        "Your {app_name} account has been temporarily locked due to "
        "{failed_attempts} failed login attempts."
    ),
    "email.lockout.until": "Locked until: {until}",
    "email.lockout.ip": "IP address: {ip_address}",
    "email.lockout.advice": (
        "If this wasn't you, please reset your password as soon as the lockout expires."
    ),
    # Compromised password
    "email.compromised.subject": "Action required: Update your {app_name} password",
    "email.compromised.body": (
        "We detected that your {app_name} password appears in a known "
        "data breach. Your account has not been compromised, but you "
        "should change your password immediately."
    ),
    "email.compromised.action": (
        "Please log in and update your password as soon as possible."
    ),
    # Common error messages (used by validators / API responses)
    "error.invalid_credentials": "Invalid credentials.",
    "error.account_locked": "Account is locked.",
    "error.token_expired": "Token has expired.",
    "error.token_invalid": "Invalid or expired token.",
    "error.rate_limit_exceeded": "Too many requests. Please try again later.",
}

FR_MESSAGES: dict[str, str] = {
    # Shared by the emails
    "email.greeting": "Bonjour,",
    "email.link_expiry": "Ce lien expire le {expiry}.",
    "email.ignore": (
        "Si vous n'avez pas fait cette demande, vous pouvez ignorer cet e-mail."
    ),
    "email.minute": "1\u00a0minute",
    "email.minutes": "{minutes}\u00a0minutes",
    # Password reset email
    "email.password_reset.subject": (
        "R\u00e9initialiser votre mot de passe {app_name}"
    ),
    "email.password_reset.intro": (
        "Nous avons re\u00e7u une demande de r\u00e9initialisation de votre "
        "mot de passe."
    ),
    "email.password_reset.cta": (
        "Cliquez sur ce lien pour d\u00e9finir un nouveau mot de passe\u00a0:"
    ),
    "email.password_reset.button": "R\u00e9initialiser votre mot de passe",
    # Email verification
    "email.verification.subject": "V\u00e9rifier votre e-mail {app_name}",
    "email.verification.welcome": "Bienvenue sur {app_name}\u00a0!",
    "email.verification.cta": (
        "Veuillez v\u00e9rifier votre adresse e-mail en cliquant sur ce lien\u00a0:"
    ),
    "email.verification.button": "V\u00e9rifier l'adresse",
    # Email change
    "email.change.subject": "Confirmer votre nouvel e-mail {app_name}",
    "email.change.intro": (
        "Quelqu'un a demand\u00e9 \u00e0 utiliser cette adresse pour son "
        "compte {app_name}."
    ),
    "email.change.cta": "Cliquez sur ce lien pour la confirmer\u00a0:",
    "email.change.button": "Confirmer cette adresse",
    "email.changed.subject": "Votre e-mail {app_name} a \u00e9t\u00e9 modifi\u00e9",
    "email.changed.body": (
        "L'adresse e-mail de votre compte {app_name} a \u00e9t\u00e9 "
        "remplac\u00e9e par {new_email}."
    ),
    "email.changed.advice": "Si ce n'\u00e9tait pas vous, contactez-nous sans attendre.",
    # Magic link
    "email.magic_link.subject": "Connexion \u00e0 votre compte",
    "email.magic_link.cta": "Cliquez sur ce lien pour vous connecter\u00a0:",
    "email.magic_link.button": "Se connecter",
    "email.magic_link.expiry": "Ce lien expire dans {lifetime}.",
    # OTP
    "email.otp.subject": "Code de v\u00e9rification {app_name}\u00a0: {code}",
    "email.otp.intro": "Votre code de v\u00e9rification {app_name} est\u00a0:",
    "email.otp.expiry": "Ce code expire dans {lifetime}.",
    # Lockout
    "email.lockout.subject": "Compte {app_name} verrouill\u00e9",
    "email.lockout.body": (
        "Votre compte {app_name} a \u00e9t\u00e9 temporairement "
        "verrouill\u00e9 suite \u00e0 {failed_attempts} tentatives de "
        "connexion \u00e9chou\u00e9es."
    ),
    "email.lockout.until": "Verrouill\u00e9 jusqu'au\u00a0: {until}",
    "email.lockout.ip": "Adresse IP\u00a0: {ip_address}",
    "email.lockout.advice": (
        "Si ce n'\u00e9tait pas vous, r\u00e9initialisez votre mot de passe "
        "d\u00e8s la fin du verrouillage."
    ),
    # Compromised
    "email.compromised.subject": (
        "Action requise\u00a0: changez votre mot de passe {app_name}"
    ),
    "email.compromised.body": (
        "Votre mot de passe {app_name} figure dans une fuite de "
        "donn\u00e9es connue. Votre compte n'a pas \u00e9t\u00e9 "
        "compromis, mais vous devriez changer votre mot de passe "
        "imm\u00e9diatement."
    ),
    "email.compromised.action": (
        "Connectez-vous et changez votre mot de passe d\u00e8s que possible."
    ),
    "error.invalid_credentials": "Identifiants invalides.",
    "error.account_locked": "Compte verrouill\u00e9.",
    "error.token_expired": "Le jeton a expir\u00e9.",
    "error.token_invalid": "Jeton invalide ou expir\u00e9.",
    "error.rate_limit_exceeded": (
        "Trop de requ\u00eates. Veuillez r\u00e9essayer plus tard."
    ),
}


def _build() -> Translator:
    translator = Translator(default_locale="en")
    translator.add_catalog("en", Catalog(messages=dict(EN_MESSAGES)))
    translator.add_catalog("fr", Catalog(messages=dict(FR_MESSAGES)))
    return translator


# Module-level singleton
builtin_translator: Translator = _build()


__all__ = [
    "EN_MESSAGES",
    "FR_MESSAGES",
    "builtin_translator",
]
