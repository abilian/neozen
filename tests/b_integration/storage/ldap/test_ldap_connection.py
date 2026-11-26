"""LDAP connections over the network, against a small server on localhost.

The other LDAP tests replace `bind_async`: none of them would notice that it
doesn't bind, or where ldap3 takes the password.
"""

from __future__ import annotations

import contextlib
import ipaddress
import socketserver
import ssl
import threading
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from neozen.storage.ldap import LDAPConfig, LDAPConnectionError, authenticate_user
from neozen.storage.ldap.connection import bind_async, search_async, unbind_async

pytestmark = pytest.mark.anyio

MODES = ["ldaps", "start_tls", "clear"]
PEOPLE = {b"cn=svc,dc=x": b"service-secret", b"cn=ann,dc=x": b"ann-secret"}

# Operations and result codes (RFC 4511).
BIND, UNBIND, SEARCH, EXTENDED = 0x60, 0x42, 0x63, 0x77
SUCCESS, REFERRAL, INVALID_CREDENTIALS = 0, 10, 49


def _tlv(tag: int, *parts: bytes) -> bytes:
    body = b"".join(parts)
    assert len(body) < 128, "one byte of length is enough here"
    return bytes([tag, len(body)]) + body


def _result(code: int, *more: bytes) -> bytes:
    return _tlv(0x0A, bytes([code])) + _tlv(4) + _tlv(4) + b"".join(more)


def _entry(dn: bytes, **attributes: bytes) -> bytes:
    values = [
        _tlv(0x30, _tlv(4, name.encode()), _tlv(0x31, _tlv(4, value)))
        for name, value in attributes.items()
    ]
    return _tlv(0x64, _tlv(4, dn), _tlv(0x30, *values))


class Directory(socketserver.ThreadingTCPServer):
    """An LDAP server that knows `PEOPLE`, and answers a search under dc=x
    with Ann, or with what `referral` or `reference` points to."""

    daemon_threads = True

    def __init__(self, mode: str, tls: ssl.SSLContext) -> None:
        super().__init__(("127.0.0.1", 0), _Exchange)
        self.mode = mode
        self.tls = tls
        self.binds: list[bool] = []
        self.contacted = False
        self.referral: str | None = None
        self.reference: str | None = None
        threading.Thread(target=self.serve_forever, daemon=True).start()

    @property
    def url(self) -> str:
        scheme = "ldaps" if self.mode == "ldaps" else "ldap"
        return f"{scheme}://localhost:{self.server_address[1]}"

    def close(self) -> None:
        self.shutdown()
        self.server_close()

    def answers(self, operation: int, request: bytes) -> Iterator[bytes]:
        if operation == EXTENDED:  # StartTLS, the only one ldap3 sends here
            yield _tlv(0x78, _result(SUCCESS))
        elif operation == BIND:
            known = any(dn in request and pw in request for dn, pw in PEOPLE.items())
            self.binds.append(known)
            yield _tlv(0x61, _result(SUCCESS if known else INVALID_CREDENTIALS))
        elif operation == SEARCH:
            yield from self._found(request)

    def _found(self, request: bytes) -> Iterator[bytes]:
        if b"dc=x" not in request:  # ldap3 reads the schema
            yield _tlv(0x65, _result(SUCCESS))
            return
        if self.referral is not None:
            to = _tlv(0xA3, _tlv(4, self.referral.encode()))
            yield _tlv(0x65, _result(REFERRAL, to))
            return
        yield _entry(b"cn=ann,dc=x", mail=b"ann@example.org", uid=b"ann")
        if self.reference is not None:
            yield _tlv(0x73, _tlv(4, self.reference.encode()))
        yield _tlv(0x65, _result(SUCCESS))


class _Exchange(socketserver.BaseRequestHandler):
    """One client's connection: a request, its answers, until it leaves."""

    def handle(self) -> None:
        directory = self.server
        assert isinstance(directory, Directory)
        directory.contacted = True
        client = self.request
        with contextlib.suppress(OSError):  # the client left
            if directory.mode == "ldaps":
                client = directory.tls.wrap_socket(client, server_side=True)
            while request := client.recv(65536):
                # The message's id, an INTEGER of one byte or more: ldap3
                # counts them for the whole process.
                start = 2 if request[1] < 128 else 2 + (request[1] & 127)
                end = start + 2 + request[start + 1]
                message_id, operation = request[start + 2 : end], request[end]
                for answer in directory.answers(operation, request):
                    client.sendall(_tlv(0x30, _tlv(2, message_id), answer))
                if operation == EXTENDED:
                    client = directory.tls.wrap_socket(client, server_side=True)


@pytest.fixture(scope="module")
def certificate(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """A key and a certificate for localhost, its own authority."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "localhost")])
    now = datetime.now(UTC)
    names = [
        x509.DNSName("localhost"),
        x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
    ]
    signed = (
        x509
        .CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(hours=1))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(x509.SubjectAlternativeName(names), critical=False)
        .sign(key, hashes.SHA256())
    )
    path = tmp_path_factory.mktemp("ldap") / "server.pem"
    path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        + signed.public_bytes(serialization.Encoding.PEM)
    )
    return path


@pytest.fixture
def tls(certificate: Path) -> ssl.SSLContext:
    """The servers' TLS (not `context`: pytest-playwright has one)."""
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(certificate)
    return tls


@pytest.fixture(params=MODES)
def directory(
    request: pytest.FixtureRequest, tls: ssl.SSLContext
) -> Iterator[Directory]:
    directory = Directory(request.param, tls)
    yield directory
    directory.close()


@pytest.fixture
def config(directory: Directory, certificate: Path) -> LDAPConfig:
    return LDAPConfig(
        url=directory.url,
        start_tls=directory.mode == "start_tls",
        allow_cleartext_bind=directory.mode == "clear",
        ca_certs_file=str(certificate),
        base_dn="dc=x",
        bind_dn="cn=svc,dc=x",
        bind_password="service-secret",
    )


async def test_the_right_password_signs_in(
    directory: Directory, config: LDAPConfig
) -> None:
    subject = await authenticate_user(config, "ann@example.org", "ann-secret")

    assert subject is not None
    assert subject.email == "ann@example.org"
    assert directory.binds == [True, True]  # the service account, then Ann


async def test_a_wrong_password_is_refused(
    directory: Directory, config: LDAPConfig
) -> None:
    assert await authenticate_user(config, "ann@example.org", "wrong") is None
    assert directory.binds == [True, False]


async def test_a_bind_with_a_wrong_password_gives_no_connection(
    config: LDAPConfig,
) -> None:
    """It gave one over ldaps:// from 0.10.0 to 0.13.0, without binding."""
    with pytest.raises(LDAPConnectionError, match="invalidCredentials"):
        await bind_async(config, dn="cn=ann,dc=x", password="wrong")


@pytest.mark.parametrize("other_mode", ["clear", "start_tls", "ldaps"])
async def test_a_referral_is_not_followed(
    directory: Directory,
    config: LDAPConfig,
    tls: ssl.SSLContext,
    other_mode: str,
) -> None:
    """ldap3 would bind wherever it points, with the service account's password."""
    other = Directory(other_mode, tls)
    directory.referral = f"{other.url}/dc=x"
    connection = await bind_async(config)

    with pytest.raises(LDAPConnectionError, match="referral"):
        await search_async(
            connection, base_dn="dc=x", search_filter="(uid=ann)", attributes=["mail"]
        )

    await unbind_async(connection)
    other.close()
    assert not other.contacted


async def test_a_reference_among_the_results_is_not_followed(
    directory: Directory, config: LDAPConfig, tls: ssl.SSLContext
) -> None:
    """What Active Directory adds to a search from the root of a domain."""
    other = Directory("clear", tls)
    directory.reference = f"{other.url}/dc=x"

    subject = await authenticate_user(config, "ann@example.org", "ann-secret")

    other.close()
    assert subject is not None
    assert not other.contacted
