"""Unit tests for the audit log entry types."""

from __future__ import annotations

from datetime import UTC, datetime

from neozen.core.audit.types import AuditActions, AuditLogEntry, AuditOutcome


class TestAuditActions:
    """Tests for AuditActions constants."""

    def test_login_action(self) -> None:
        """Test login action constant."""
        assert AuditActions.LOGIN == "login"

    def test_password_change_action(self) -> None:
        """Test password change action constant."""
        assert AuditActions.PASSWORD_CHANGE == "password_change"

    def test_token_issue_action(self) -> None:
        """Test token issue action constant."""
        assert AuditActions.TOKEN_ISSUE == "token_issue"


class TestAuditOutcome:
    """Tests for AuditOutcome constants."""

    def test_success(self) -> None:
        """Test success outcome."""
        assert AuditOutcome.SUCCESS == "success"

    def test_failure(self) -> None:
        """Test failure outcome."""
        assert AuditOutcome.FAILURE == "failure"

    def test_error(self) -> None:
        """Test error outcome."""
        assert AuditOutcome.ERROR == "error"


class TestAuditLogEntry:
    """Tests for AuditLogEntry."""

    def test_create_entry(self) -> None:
        """Test creating an audit log entry."""
        now = datetime.now(UTC)
        entry = AuditLogEntry(
            id="entry1",
            timestamp=now,
            event_type="auth",
            action=AuditActions.LOGIN,
            outcome=AuditOutcome.SUCCESS,
            subject_id="user123",
        )

        assert entry.id == "entry1"
        assert entry.timestamp == now
        assert entry.event_type == "auth"
        assert entry.action == "login"
        assert entry.outcome == "success"
        assert entry.subject_id == "user123"

    def test_entry_defaults(self) -> None:
        """Test audit log entry defaults."""
        entry = AuditLogEntry(
            id="entry1",
            timestamp=datetime.now(UTC),
            event_type="auth",
            action="login",
            outcome="success",
        )

        assert entry.subject_id is None
        assert entry.actor_id is None
        assert entry.ip_address is None
        assert entry.user_agent is None
        assert entry.resource_type is None
        assert entry.resource_id is None
        assert entry.details == {}
        assert entry.request_id is None
