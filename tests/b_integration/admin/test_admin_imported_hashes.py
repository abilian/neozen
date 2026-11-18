"""Console sign-in with password hashes imported from another application."""

from __future__ import annotations

from pathlib import Path

import anyio
import pytest
from litestar.testing import TestClient
from pwdlib.hashers.bcrypt import BcryptHasher
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from neozen.admin.app import create_admin_app
from neozen.admin.config import AdminConfig
from neozen.admin.services import AdminService

from .conftest import BASE_URL, SECRET_KEY, send_csrf_token


def _signs_in(tmp_path: Path, hashed_password: str, password: str) -> bool:
    """Whether an admin whose stored hash is `hashed_password` gets in."""
    db_url = f"sqlite+aiosqlite:///{tmp_path / 'admin.db'}"

    async def create_admin() -> None:
        engine = create_async_engine(db_url)
        async with async_sessionmaker(engine)() as session:
            service = AdminService(session)
            subject = await service.create_subject(
                email="a@example.com", password=hashed_password
            )
            await service.assign_role_to_subject(subject.id, "admin")
            await session.commit()
        await engine.dispose()

    app = create_admin_app(AdminConfig(db_url=db_url, secret_key=SECRET_KEY))
    with TestClient(app=app, base_url=BASE_URL) as client:
        anyio.run(create_admin)
        send_csrf_token(client)
        response = client.post(
            "/login",
            data={"email": "a@example.com", "password": password},
            follow_redirects=False,
        )
        assert response.status_code == 303  # not a server error
        return client.get("/users", follow_redirects=False).status_code == 200


def test_an_imported_bcrypt_admin_signs_in(tmp_path: Path) -> None:
    assert _signs_in(tmp_path, BcryptHasher().hash("secret"), "secret")


@pytest.mark.parametrize(
    "hashed",
    [
        "ab12$cd34",  # a scheme no hasher reads
        "$fsx$$2b$12$" + "a" * 53,  # Flask-Security: needs the app's salt
    ],
)
def test_a_hash_no_hasher_reads_is_a_wrong_password(
    tmp_path: Path, hashed: str
) -> None:
    assert not _signs_in(tmp_path, hashed, "secret")
