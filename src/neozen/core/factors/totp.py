"""TOTP (Time-based One-Time Password) authentication factor for NeoZen.

Implements RFC 6238 TOTP with:
- Enrollment with QR code generation
- Authentication with code verification
- Backup codes for recovery
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import io
import secrets
import typing
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from anyio import to_thread

from neozen.core.exceptions import NeoZenException
from neozen.core.factors.password import PasswordHasherProtocol, verify_hash
from neozen.core.security.lockout import LockoutConfig, LockoutManager
from neozen.core.security.rate_limit_store import InMemoryRateLimitStore
from neozen.core.utils import hex_id

# Error messages
_PYOTP_REQUIRED = "pyotp is required for TOTP support"
_NO_ENROLLMENT_PENDING = "No TOTP enrollment pending"


class TOTPError(NeoZenException):
    """Base exception for TOTP errors."""


class TOTPNotEnabledError(TOTPError):
    """Raised when TOTP is not enabled for a subject."""

    def __init__(self) -> None:
        super().__init__("TOTP is not enabled for this account")


class InvalidTOTPCodeError(TOTPError):
    """Raised when a TOTP code is invalid."""

    def __init__(self, message: str = "Invalid TOTP code") -> None:
        super().__init__(message)


# NIST SP 800-63B-4 §3.1.4: 112 bits. pyotp 2.12 refuses shorter secrets too.
_MIN_SECRET_BYTES = 14


class UnusableTOTPSecretError(InvalidTOTPCodeError):
    """Raised when the stored secret is not base32 or under 112 bits.

    No code can be checked against it: the subject must set up TOTP again.
    An `InvalidTOTPCodeError`, so a handler of wrong codes refuses it too.
    """

    def __init__(self) -> None:
        super().__init__("This account's TOTP secret is unusable; set up TOTP again")


class InvalidBackupCodeError(TOTPError):
    """Raised when a backup code is invalid."""

    def __init__(self) -> None:
        super().__init__("Invalid or already used backup code")


class TOTPLockedError(TOTPError):
    """Raised when too many wrong codes locked the subject's second factor."""

    def __init__(self) -> None:
        super().__init__("Too many invalid codes; try again later")


class TOTPAlreadyEnabledError(TOTPError):
    """Raised when trying to enable TOTP that's already enabled."""

    def __init__(self) -> None:
        super().__init__("TOTP is already enabled for this account")


class TOTPSubjectModel(typing.Protocol):
    """Protocol for subjects with TOTP support."""

    id: str
    totp_secret: str | None
    totp_enabled: bool
    totp_confirmed_at: datetime | None
    totp_last_counter: int | None


class BackupCodeModel(typing.Protocol):
    """Protocol for backup code records."""

    id: str
    subject_id: str
    code_hash: str
    used_at: datetime | None
    created_at: datetime


class BackupCodeRepositoryProtocol[Model: BackupCodeModel](typing.Protocol):
    """Protocol for backup code storage."""

    async def get_many_by(
        self,
        *,
        offset: int = 0,
        limit: int | None = None,
        **filters: typing.Any,
    ) -> list[Model]: ...

    async def get_one_by(self, **filters: typing.Any) -> Model: ...

    async def create(self, **data: typing.Any) -> Model: ...

    async def update_obj(self, obj: Model, **data: typing.Any) -> Model: ...

    async def claim(self, obj: Model, field: str, value: typing.Any) -> bool: ...

    async def delete(self, obj: Model) -> None: ...


class SubjectRepositoryProtocol[S: TOTPSubjectModel](typing.Protocol):
    """Protocol for subject storage."""

    async def update_obj(self, obj: S, **data: typing.Any) -> S: ...

    async def advance(self, obj: S, field: str, value: typing.Any) -> bool:
        """Set `field` to `value` if it is still NULL or lower, decided in
        the database; whether this call did. `obj` is updated if so.

        Required: it is what lets one code pass once when two requests
        bring it at the same moment.
        """
        ...

    async def swap(
        self, obj: S, field: str, expected: typing.Any, value: typing.Any
    ) -> bool:
        """Set `field` to `value` if it still holds `expected`, decided in
        the database; whether this call did. `obj` is updated if so.

        Required: an enrollment acts on the subject as it was read, and a
        concurrent one, or a disable, may have changed it since. With
        `expected == value` it is a check, which holds only if this
        repository's writes for one request share a transaction (see
        `ClaimingRepositoryProtocol.swap`).
        """
        ...


# What authenticator apps support (Key Uri Format), by `TOTPConfig` name.
_DIGESTS = {"SHA1": hashlib.sha1, "SHA256": hashlib.sha256, "SHA512": hashlib.sha512}


def is_usable_totp_secret(secret: str) -> bool:
    """Base32, and at least 112 bits (RFC 4226 §4), whatever pyotp accepts."""
    padded = secret + "=" * (-len(secret) % 8)
    try:
        decoded = base64.b32decode(padded, casefold=True)
    except binascii.Error:
        return False
    return len(decoded) >= _MIN_SECRET_BYTES


@dataclass(frozen=True)
class TOTPConfig:
    """Configuration for TOTP factor.

    Attributes:
        issuer: The issuer name shown in authenticator apps.
        digits: Number of digits in TOTP code (default 6).
        interval: Time interval in seconds (default 30).
        algorithm: Hash algorithm (default SHA1 for compatibility).
        backup_code_count: Number of backup codes to generate.
        backup_code_length: Length of each backup code.

    """

    issuer: str = "NeoZen"
    digits: int = 6
    interval: int = 30
    algorithm: str = "SHA1"
    backup_code_count: int = 10
    backup_code_length: int = 8

    def __post_init__(self) -> None:
        if self.algorithm not in _DIGESTS:
            msg = (
                f"TOTP algorithm {self.algorithm!r} is not one of {', '.join(_DIGESTS)}"
            )
            raise ValueError(msg)


@dataclass(frozen=True)
class TOTPEnrollmentResult:
    """Result of TOTP enrollment initiation.

    Attributes:
        secret: The base32-encoded secret key.
        provisioning_uri: The otpauth:// URI for QR codes.
        qr_code_data_uri: Base64 data URI of QR code image.

    """

    secret: str
    provisioning_uri: str
    qr_code_data_uri: str | None = None


def _render_qr_data_uri(provisioning_uri: str) -> str:
    """Render the provisioning URI as a base64-encoded PNG data URI.

    Raises ``ImportError`` if the optional ``qrcode`` dependency is not
    installed; callers decide whether that's a hard failure or a soft
    "no QR code today" outcome.
    """
    import qrcode  # ruff: ignore[import-outside-top-level]

    qr = qrcode.QRCode(
        version=1,
        error_correction=qrcode.constants.ERROR_CORRECT_L,
        box_size=10,
        border=4,
    )
    qr.add_data(provisioning_uri)
    qr.make(fit=True)

    img = qr.make_image(fill_color="black", back_color="white")
    buffer = io.BytesIO()
    img.save(buffer, format="PNG")  # type: ignore[call-arg]  # ty: ignore[unknown-argument]
    buffer.seek(0)
    base64_data = base64.b64encode(buffer.getvalue()).decode("utf-8")
    return f"data:image/png;base64,{base64_data}"


# The default attempt count, one per process: applications build the factor
# per request, and a count per factor would start over at each one.
_PROCESS_LOCKOUT = LockoutManager(LockoutConfig(), InMemoryRateLimitStore())


@dataclass
class TOTPFactor[S: TOTPSubjectModel]:
    """TOTP-based two-factor authentication.

    Provides enrollment, verification, and backup code management
    following RFC 6238.
    """

    config: TOTPConfig
    subject_repository: SubjectRepositoryProtocol[S]
    backup_code_repository: BackupCodeRepositoryProtocol[typing.Any] | None = None
    hasher: PasswordHasherProtocol | None = None
    id_generator: typing.Callable[[], str] = hex_id
    # Counts wrong TOTP and backup codes per subject; a 6-digit code falls to
    # brute force without it. The default is shared by every factor in this
    # process; pass one on a shared store when several processes serve logins.
    lockout: LockoutManager = field(default_factory=lambda: _PROCESS_LOCKOUT)
    _pyotp: typing.Any = field(default=None, repr=False)

    def __post_init__(self) -> None:
        """Import pyotp, an optional dependency (the ``totp`` extra)."""
        try:
            import pyotp  # ruff: ignore[import-outside-top-level]
        except ImportError as e:
            raise TOTPError(_PYOTP_REQUIRED) from e
        self._pyotp = pyotp

    def _generate_secret(self) -> str:
        """Generate a new TOTP secret."""
        return self._pyotp.random_base32()

    def _get_totp(self, secret: str) -> typing.Any:
        """Create a TOTP instance for the given secret.

        Raises:
            UnusableTOTPSecretError: If the secret is not base32 or too short,
                whatever pyotp's version accepts.
        """
        if not is_usable_totp_secret(secret):
            raise UnusableTOTPSecretError
        return self._pyotp.TOTP(
            secret,
            digits=self.config.digits,
            interval=self.config.interval,
            digest=_DIGESTS[self.config.algorithm],
        )

    def _generate_qr_code(self, provisioning_uri: str) -> str | None:
        """Generate a QR code data URI for the provisioning URI.

        Returns None if the optional ``qrcode`` dependency is not installed.
        """
        try:
            return _render_qr_data_uri(provisioning_uri)
        except ImportError:
            return None

    def _generate_backup_codes(self) -> list[str]:
        """Generate a set of backup codes."""
        codes = []
        for _ in range(self.config.backup_code_count):
            # Generate alphanumeric code, uppercase for readability
            code = "".join(
                secrets.choice("ABCDEFGHJKLMNPQRSTUVWXYZ23456789")
                for _ in range(self.config.backup_code_length)
            )
            # Format as XXXX-XXXX for 8 char codes
            if len(code) == 8:
                code = f"{code[:4]}-{code[4:]}"
            codes.append(code)
        return codes

    def _normalize_backup_code(self, code: str) -> str:
        """Normalize a backup code by removing dashes and uppercasing."""
        return code.replace("-", "").upper()

    async def begin_enrollment(
        self,
        subject: S,
        account_name: str | None = None,
    ) -> TOTPEnrollmentResult:
        """Begin TOTP enrollment for a subject.

        Generates a new secret but does NOT enable TOTP until confirmed.

        Args:
            subject: The subject to enroll.
            account_name: The account name shown in authenticator apps.

        Returns:
            Enrollment result with secret and QR code.

        Raises:
            TOTPAlreadyEnabledError: If TOTP is already enabled.

        """
        if subject.totp_enabled:
            raise TOTPAlreadyEnabledError
        # Still off in the database: a confirmation that went first would be
        # left enabled with this new secret, which nobody confirmed.
        if not await self.subject_repository.swap(
            subject, "totp_enabled", expected=False, value=False
        ):
            raise TOTPAlreadyEnabledError

        secret = self._generate_secret()

        # Store secret but don't enable yet
        await self.subject_repository.update_obj(
            subject,
            totp_secret=secret,
            totp_enabled=False,
            totp_confirmed_at=None,
            totp_last_counter=None,
        )

        totp = self._get_totp(secret)
        provisioning_uri = totp.provisioning_uri(
            name=account_name or subject.id,
            issuer_name=self.config.issuer,
        )

        qr_code = self._generate_qr_code(provisioning_uri)

        return TOTPEnrollmentResult(
            secret=secret,
            provisioning_uri=provisioning_uri,
            qr_code_data_uri=qr_code,
        )

    async def confirm_enrollment(
        self,
        subject: S,
        code: str,
    ) -> tuple[S, list[str]]:
        """Confirm TOTP enrollment by verifying a code.

        Args:
            subject: The subject to confirm enrollment for.
            code: The TOTP code to verify.

        Returns:
            Tuple of updated subject and list of backup codes.

        Raises:
            TOTPError: If no enrollment is pending.
            InvalidTOTPCodeError: If the code is invalid, or its step spent.
            UnusableTOTPSecretError: If the stored secret is under 112 bits.

        """
        if subject.totp_secret is None:
            raise TOTPError(_NO_ENROLLMENT_PENDING)

        if subject.totp_enabled:
            raise TOTPAlreadyEnabledError

        checked = subject.totp_secret
        counter = self._accepted_counter(checked, code, None)

        # Enabled with the secret the code was checked against, and once: a
        # new enrollment, a disable, or another confirmation may have gone
        # first since the subject was read. The step is spent before: a
        # confirmation undone by a disable can't be made again with it.
        repository = self.subject_repository
        if not await repository.swap(subject, "totp_secret", checked, checked):
            raise TOTPError(_NO_ENROLLMENT_PENDING)
        if not await repository.advance(subject, "totp_last_counter", counter):
            raise InvalidTOTPCodeError
        if not await repository.swap(
            subject, "totp_enabled", expected=False, value=True
        ):
            raise TOTPAlreadyEnabledError
        updated_subject = await repository.update_obj(
            subject, totp_confirmed_at=datetime.now(UTC)
        )

        # Generate backup codes
        backup_codes = await self._generate_and_store_backup_codes(subject.id)

        return updated_subject, backup_codes

    async def _generate_and_store_backup_codes(self, subject_id: str) -> list[str]:
        """Generate and store backup codes."""
        if self.backup_code_repository is None or self.hasher is None:
            return []

        # Delete existing backup codes
        existing = await self.backup_code_repository.get_many_by(subject_id=subject_id)
        for code in existing:
            await self.backup_code_repository.delete(code)

        # Generate new codes
        codes = self._generate_backup_codes()
        now = datetime.now(UTC)

        for code in codes:
            normalized = self._normalize_backup_code(code)
            code_hash = await to_thread.run_sync(self.hasher.hash, normalized)
            await self.backup_code_repository.create(
                id=self.id_generator(),
                subject_id=subject_id,
                code_hash=code_hash,
                used_at=None,
                created_at=now,
            )

        return codes

    async def authenticate(
        self,
        subject: S,
        code: str,
    ) -> bool:
        """Authenticate using a TOTP code.

        Args:
            subject: The subject to authenticate.
            code: The TOTP code to verify.

        Returns:
            True if authentication succeeds.

        Raises:
            TOTPNotEnabledError: If TOTP is not enabled.
            InvalidTOTPCodeError: If the code is invalid.
            UnusableTOTPSecretError: If the stored secret is under 112 bits.

        """
        return await self._check(subject, code, backup_codes=False)

    async def verify(
        self,
        subject: S,
        code: str,
    ) -> bool:
        """Authenticate with a TOTP code or, failing that, a backup code.

        For a form with one field taking either: the pair counts as one
        attempt against the limit, where `authenticate` then
        `use_backup_code` would count two.

        Args:
            subject: The subject to authenticate.
            code: A TOTP code or a backup code.

        Returns:
            True if authentication succeeds.

        Raises:
            TOTPNotEnabledError: If TOTP is not enabled.
            InvalidTOTPCodeError: If the code is neither.
            UnusableTOTPSecretError: If the stored secret is under 112 bits
                and the code is no backup code.

        """
        return await self._check(subject, code, backup_codes=True)

    async def _check(self, subject: S, code: str, *, backup_codes: bool) -> bool:
        """Check `code` as one attempt; a backup code too if `backup_codes`."""
        if not subject.totp_enabled or subject.totp_secret is None:
            raise TOTPNotEnabledError

        key = await self._count_attempt(subject)
        try:
            counter = self._accepted_counter(
                subject.totp_secret, code, subject.totp_last_counter
            )
            await self._spend(subject, counter)
        except InvalidTOTPCodeError:
            if not (backup_codes and await self._spend_backup_code(subject, code)):
                await self.lockout.lock_if_reached(key)
                raise
        await self.lockout.record_success(key)
        return True

    async def _spend(self, subject: S, counter: int) -> None:
        """Record `counter` as the last accepted step.

        Decided in the database: of two requests with one code at the
        same moment, one gets through.

        Raises:
            InvalidTOTPCodeError: Another request just spent this step, or
                the secret the code was checked against is gone.
        """
        # Still the secret read: after a disable and a new enrollment, the
        # last step starts over, and this one would be accepted again.
        repository = self.subject_repository
        secret = subject.totp_secret
        if not await repository.swap(
            subject, "totp_secret", secret, secret
        ) or not await repository.advance(subject, "totp_last_counter", counter):
            raise InvalidTOTPCodeError

    async def _count_attempt(self, subject: S) -> str:
        """Count an attempt before its code is checked; its key.

        Counted first, so that concurrent guesses can't all pass a check
        none of them is counted in yet; a right code then clears the count,
        a wrong one locks once the count reaches the limit (`_failed`).

        Raises:
            TOTPLockedError: If locked, or this attempt is past the limit.
        """
        key = f"totp:{subject.id}"
        if (await self.lockout.is_locked(key)).is_locked:
            raise TOTPLockedError
        status = await self.lockout.count_attempt(key)
        if status.is_locked:
            raise TOTPLockedError
        if status.failed_attempts > self.lockout.config.max_failed_attempts:
            await self.lockout.lock_if_reached(key)
            raise TOTPLockedError
        return key

    def _accepted_counter(self, secret: str, code: str, last: int | None) -> int:
        """The time step `code` belongs to, if it is valid and new.

        Accepts one step of clock drift either way. A code is good once
        (RFC 6238 §5.2): a step at or before the last accepted one is refused.

        Raises:
            InvalidTOTPCodeError: If the code is wrong or already used.
        """
        totp = self._get_totp(secret)
        now = datetime.now(UTC)
        for drift in (-1, 0, 1):
            moment = now + timedelta(seconds=drift * self.config.interval)
            if totp.verify(code, for_time=moment):
                counter = totp.timecode(moment)
                if last is not None and counter <= last:
                    break
                return counter
        raise InvalidTOTPCodeError

    async def use_backup_code(
        self,
        subject: S,
        code: str,
    ) -> bool:
        """Authenticate using a backup code.

        Args:
            subject: The subject to authenticate.
            code: The backup code to use.

        Returns:
            True if authentication succeeds.

        Raises:
            TOTPNotEnabledError: If TOTP is not enabled.
            InvalidBackupCodeError: If the code is invalid or already used.

        """
        if not subject.totp_enabled:
            raise TOTPNotEnabledError

        key = await self._count_attempt(subject)
        if await self._spend_backup_code(subject, code):
            await self.lockout.record_success(key)
            return True
        await self.lockout.lock_if_reached(key)
        raise InvalidBackupCodeError

    async def _spend_backup_code(self, subject: S, code: str) -> bool:
        """Mark the subject's matching unused backup code used, if there is one."""
        if self.backup_code_repository is None or self.hasher is None:
            return False
        normalized = self._normalize_backup_code(code)
        backup_codes = await self.backup_code_repository.get_many_by(
            subject_id=subject.id,
            used_at=None,
        )
        for backup_code in backup_codes:
            is_match, _ = await verify_hash(
                self.hasher, normalized, backup_code.code_hash
            )
            if is_match:
                # Of two concurrent uses, one gets through.
                return await self.backup_code_repository.claim(
                    backup_code, "used_at", datetime.now(UTC)
                )
        return False

    async def disable(self, subject: S) -> S:
        """Disable TOTP for a subject.

        Args:
            subject: The subject to disable TOTP for.

        Returns:
            The updated subject.

        """
        # Nothing to disable, as read: writing anyway would act on what an
        # enrollment since then stored, and only in part (see below).
        if not subject.totp_enabled and subject.totp_secret is None:
            return subject

        # Delete backup codes
        if self.backup_code_repository:
            existing = await self.backup_code_repository.get_many_by(
                subject_id=subject.id
            )
            for code in existing:
                await self.backup_code_repository.delete(code)

        # Disable TOTP
        disabled = await self.subject_repository.update_obj(
            subject,
            totp_secret=None,
            totp_enabled=False,
            totp_confirmed_at=None,
        )
        # An ORM writes only what differs from `subject` as read: a
        # confirmation since then would be left enabled, with no secret.
        await self.subject_repository.swap(
            disabled, "totp_enabled", expected=True, value=False
        )
        return disabled

    async def regenerate_backup_codes(self, subject: S) -> list[str]:
        """Regenerate backup codes for a subject.

        Args:
            subject: The subject to regenerate codes for.

        Returns:
            List of new backup codes.

        Raises:
            TOTPNotEnabledError: If TOTP is not enabled.

        """
        if not subject.totp_enabled:
            raise TOTPNotEnabledError

        return await self._generate_and_store_backup_codes(subject.id)

    async def get_remaining_backup_codes_count(self, subject: S) -> int:
        """Get the count of remaining unused backup codes.

        Args:
            subject: The subject to check.

        Returns:
            Number of remaining unused backup codes.

        """
        if self.backup_code_repository is None:
            return 0

        codes = await self.backup_code_repository.get_many_by(
            subject_id=subject.id,
            used_at=None,
        )
        return len(codes)


__all__ = [
    "BackupCodeModel",
    "BackupCodeRepositoryProtocol",
    "InvalidBackupCodeError",
    "InvalidTOTPCodeError",
    "TOTPAlreadyEnabledError",
    "TOTPConfig",
    "TOTPEnrollmentResult",
    "TOTPError",
    "TOTPFactor",
    "TOTPLockedError",
    "TOTPNotEnabledError",
    "TOTPSubjectModel",
    "UnusableTOTPSecretError",
    "is_usable_totp_secret",
]
