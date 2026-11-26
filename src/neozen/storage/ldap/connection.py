"""LDAP connection management.

ldap3 is synchronous, so connections run inside `to_thread.run_sync`
to keep the rest of NeoZen async.
"""

from __future__ import annotations

import ssl
from typing import TYPE_CHECKING, Any

from anyio import to_thread

if TYPE_CHECKING:
    from neozen.storage.ldap.config import LDAPConfig


class LDAPConnectionError(Exception):
    """Raised when an LDAP connection or operation fails."""


def _build_server(config: LDAPConfig) -> Any:
    """Create an ldap3 Server from config (sync helper)."""
    from ldap3 import Server, Tls  # ruff: ignore[import-outside-top-level]

    # ldap3 doesn't verify certificates unless told to: anyone on the network
    # path could collect passwords and answer every bind with success.
    return Server(
        config.url,
        use_ssl=config.use_ssl or config.url.startswith("ldaps://"),
        tls=Tls(validate=ssl.CERT_REQUIRED, ca_certs_file=config.ca_certs_file),
        connect_timeout=int(config.connect_timeout),
    )


def _bind(config: LDAPConfig, dn: str | None, password: str | None) -> Any:
    """Bind synchronously and return the ldap3.Connection.

    Returns the connection on success, raises LDAPConnectionError otherwise.
    """
    from ldap3 import (  # ruff: ignore[import-outside-top-level]
        AUTO_BIND_NO_TLS,
        AUTO_BIND_TLS_BEFORE_BIND,
        Connection,
    )
    from ldap3.core.exceptions import LDAPException  # ruff: ignore[import-outside-top-level]

    server = _build_server(config)
    try:
        conn = Connection(
            server,
            user=dn or None,
            password=password or None,
            # Not AUTO_BIND_DEFAULT, which binds in a `with` block only: any
            # password would do.
            auto_bind=(
                AUTO_BIND_TLS_BEFORE_BIND if config.start_tls else AUTO_BIND_NO_TLS
            ),
            receive_timeout=int(config.receive_timeout),
            # ldap3 follows them to any host, and binds there with this password,
            # in clear or without a look at the certificate.
            auto_referrals=False,
        )
    except LDAPException as e:
        msg = f"LDAP bind failed: {e}"
        raise LDAPConnectionError(msg) from e
    return conn


async def bind_async(
    config: LDAPConfig,
    *,
    dn: str | None = None,
    password: str | None = None,
) -> Any:
    """Bind to the LDAP server in a worker thread.

    If `dn`/`password` are not given, uses the bind_dn/bind_password
    from config (typical for searching).
    """
    actual_dn = dn if dn is not None else config.bind_dn
    actual_password = password if password is not None else config.bind_password

    return await to_thread.run_sync(_bind, config, actual_dn, actual_password)


# LDAP result codes (RFC 4511 §4.1.9).
_SUCCESS = 0
_SIZE_LIMIT_EXCEEDED = 4


async def search_async(
    conn: Any,
    *,
    base_dn: str,
    search_filter: str,
    attributes: list[str],
    size_limit: int = 0,
) -> list[Any]:
    """Run an LDAP search in a worker thread.

    Returns the list of entries (ldap3 entry objects): at most
    ``size_limit`` of them, or all with 0.

    Raises:
        LDAPConnectionError: The search failed, or the server stopped it
            short of all the entries asked for (its own size limit).
    """

    def _search() -> list[Any]:
        from ldap3 import SUBTREE  # ruff: ignore[import-outside-top-level]
        from ldap3.core.exceptions import LDAPException  # ruff: ignore[import-outside-top-level]

        try:
            conn.search(
                search_base=base_dn,
                search_filter=search_filter,
                search_scope=SUBTREE,
                attributes=attributes,
                size_limit=size_limit,
            )
        except LDAPException as e:
            msg = f"LDAP search failed: {e}"
            raise LDAPConnectionError(msg) from e
        # ldap3 reports a failed search in `conn.result`, not by raising.
        code = conn.result.get("result", 0)
        stopped_where_asked = code == _SIZE_LIMIT_EXCEEDED and size_limit > 0
        if code != _SUCCESS and not stopped_where_asked:
            msg = f"LDAP search failed: {conn.result.get('description', code)}"
            raise LDAPConnectionError(msg)
        return list(conn.entries)

    return await to_thread.run_sync(_search)


async def unbind_async(conn: Any) -> None:
    """Close an LDAP connection in a worker thread."""
    if conn is None:
        return
    await to_thread.run_sync(conn.unbind)


__all__ = [
    "LDAPConnectionError",
    "bind_async",
    "search_async",
    "unbind_async",
]
