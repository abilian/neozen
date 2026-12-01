# TOTP / MFA

NeoZen supports Time-based One-Time Password (TOTP) as a second authentication factor. Users enroll via a QR code in an authenticator app (Google Authenticator, Authy, etc.) and verify with 6-digit codes.

## Setup

```python
from neozen.core.factors.totp import TOTPFactor, TOTPConfig

factor = TOTPFactor(
    config=TOTPConfig(
        issuer="My App",
        digits=6,
        interval=30,
        backup_code_count=8,
        backup_code_length=8,
    ),
    subject_repository=user_repo_adapter,
    backup_code_repository=backup_code_repo_adapter,
    hasher=password_hasher,
)
```

## Enrollment

TOTP enrollment is a two-step process:

### Step 1: Begin Enrollment

```python
enrollment = await factor.begin_enrollment(
    user,
    account_name=user.email,
)
# enrollment.provisioning_uri  -- for QR code
# enrollment.secret            -- base32 secret (manual entry)
# enrollment.qr_code_data_uri  -- data URI for <img> tag (if qrcode installed)
```

### Step 2: Confirm with Code

The user enters a code from their authenticator app:

```python
updated_user, backup_codes = await factor.confirm_enrollment(
    user,
    code="123456",  # from authenticator app
)
# backup_codes = ["ABCD1234", "EFGH5678", ...]
# Store/display these for the user
```

## Authentication

After enrollment, verify TOTP codes during login:

```python
valid = await factor.authenticate(user, code="123456")
```

A code is good once (RFC 6238 §5.2): the factor records the time step it accepted in `totp_last_counter` and refuses that step and earlier ones. With NeoZen's SQLAlchemy repository the step is recorded by a conditional update, so of two requests sending one code at the same moment, one gets through. A repository of your own implements `advance(obj, field, value)` the same way: set the field only if it is still NULL or lower, in one conditional update, and say whether it did. It implements `swap(obj, field, expected, value)` too, which sets the field only if it still holds `expected`: enrollment acts on the subject as the request read it, and a confirmation, a new enrollment or a disable may have changed it since.

A stored secret that isn't base32, or is under 112 bits once decoded (NIST SP 800-63B), raises `UnusableTOTPSecretError`, whatever the code. The secrets NeoZen generates are 160 bits; a shorter one can only come from elsewhere, such as a migration from another system. The error is an `InvalidTOTPCodeError`, so a handler of wrong codes refuses it too; catch it first to tell the user to set up TOTP again.

## Backup Codes

If a user loses their authenticator, they can use a backup code. `authenticate` takes TOTP codes only; `use_backup_code` takes backup codes only, and `verify` takes either, for a form with one field:

```python
valid = await factor.use_backup_code(user, code="ABCD1234")
valid = await factor.verify(user, code=code)  # a TOTP code or a backup code
# Backup codes are single-use -- consumed on verification
```

Use `verify` rather than `authenticate` followed by `use_backup_code`: each call counts an attempt against the limit below, so the pair would count every wrong code twice.

## Limiting Wrong Codes

A 6-digit code falls to guessing without a limit, so `TOTPFactor` counts wrong TOTP and backup codes per subject. After 5 wrong codes, by default, it refuses every code for that subject, the right one included, by raising `TOTPLockedError`, for 30 minutes, doubling at each new lock up to 24 hours. A right code resets the count.

The count lives in the `LockoutManager` the factor is given as `lockout`. Without one, every factor in the process shares a default count in memory, so building the factor per request (it takes repositories bound to the request's database session) is fine with one process. With several worker processes, each would count on its own: create a manager on a shared store once, at startup, and pass it each time:

```python
from neozen.core.factors.totp import TOTPFactor, TOTPLockedError
from neozen.core.security.lockout import LockoutConfig, LockoutManager
from neozen.storage.sqlalchemy.security_repositories import SQLAlchemyRateLimitStore

# Once, at startup
totp_lockout = LockoutManager(
    LockoutConfig(), SQLAlchemyRateLimitStore(session_factory)
)

# Per request
factor = TOTPFactor(
    config=totp_config,
    subject_repository=user_repo_adapter,
    backup_code_repository=backup_code_repo_adapter,
    hasher=password_hasher,
    lockout=totp_lockout,
)
try:
    valid = await factor.authenticate(user, code=code)
except TOTPLockedError:
    ...  # tell the user to wait; don't reveal how long
```

The counts are kept under the key `totp:<subject id>`, apart from any password lockout.

## Login Flow with 2FA

A typical two-step login flow looks like this:

```python
# Step 1: Password
user = await password_factor.authenticate({
    "identifier": email,
    "password": password,
})

# Step 2: Check if TOTP is enabled
if user.totp_enabled:
    # Store user ID in session, redirect to TOTP page
    session["pending_2fa_user_id"] = user.id
    return redirect("/login/totp")

# No 2FA -- log in directly
login_user(user)
```

```python
# TOTP verification page
@app.route("/login/totp", methods=["POST"])
def verify_totp():
    user_id = session.pop("pending_2fa_user_id")
    user = User.get(user_id)
    code = request.form["code"]

    if await totp_factor.authenticate(user, code):
        login_user(user)
        return redirect("/dashboard")

    flash("Invalid code", "error")
    return redirect("/login/totp")
```

## Configuration

| Setting | Default | Description |
|---------|---------|-------------|
| `issuer` | (required) | App name shown in authenticator |
| `digits` | 6 | Code length |
| `interval` | 30 | Code rotation interval (seconds) |
| `backup_code_count` | 8 | Number of backup codes |
| `backup_code_length` | 8 | Length of each backup code |

## Dependencies

TOTP requires the `totp` extra:

```bash
uv add "neozen[totp]"
```

This installs `pyotp`. QR code generation optionally uses `qrcode`.
