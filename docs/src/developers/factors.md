# Factor Protocols

Factors that send a challenge and check the answer, magic links and email OTP, share one protocol: `ChallengingFactorProtocol`, on top of `FactorProtocol`. Password, TOTP and WebAuthn have APIs of their own, each in its guide.

## FactorProtocol (Base)

A factor of the protocol has these properties and methods:

```python
class FactorProtocol(Protocol):
    @property
    def factor_id(self) -> str:
        """Unique ID: 'password', 'totp', 'magic_link', etc."""

    @property
    def display_name(self) -> str:
        """Human-readable: 'Password', 'Authenticator App', etc."""

    @property
    def factor_type(self) -> str:
        """'knowledge' | 'possession' | 'inherence'"""

    async def is_enrolled(self, subject_id: str) -> bool:
        """Whether the subject has this factor set up."""

    async def supports_subject(self, subject_id: str) -> bool:
        """Whether this factor can be used by the subject."""
```

## ChallengingFactorProtocol

A factor implements it when it must issue a challenge before it can authenticate.

```python
class ChallengingFactorProtocol(FactorProtocol, Protocol):
    async def begin_authentication(self, subject_id: str, **kwargs) -> dict[str, Any]:
        """Issue a challenge. Returns challenge data."""

    async def complete_authentication(
        self, subject_id: str, response: Any, **kwargs
    ) -> bool:
        """Verify the response to the challenge."""
```

**Used by**: `MagicLinkFactor`, `EmailOTPFactor`

## Built-in Factors

| Factor | Protocols | Type | Description |
|--------|-----------|------|-------------|
| `MagicLinkFactor` | Challenging | possession | Passwordless email links |
| `EmailOTPFactor` | Challenging | possession | Codes sent by email |

`PasswordFactor`, `TOTPFactor` and `WebAuthnFactor` don't implement it: see their guides.

## Creating a Custom Factor

A factor that sends a code another way, by SMS say, implements the same protocol:

```python
class SMSCodeFactor:
    factor_id = "sms"
    display_name = "Text message"
    factor_type = "possession"

    async def is_enrolled(self, subject_id: str) -> bool:
        return await self.phones.exists(subject_id=subject_id)

    async def supports_subject(self, subject_id: str) -> bool:
        return await self.is_enrolled(subject_id)

    async def begin_authentication(
        self, subject_id: str, **kwargs
    ) -> dict: ...  # store a code's hash, send the code

    async def complete_authentication(
        self, subject_id: str, response: str, **kwargs
    ) -> bool: ...  # one guess at the stored hash, then spend it
```
