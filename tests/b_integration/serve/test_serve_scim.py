"""`neozen serve`: an identity provider provisions users over SCIM."""

from __future__ import annotations

from pathlib import Path
from typing import Any
from uuid import UUID

import pytest
from litestar import Litestar
from litestar.testing import TestClient
from pwdlib import PasswordHash

from neozen.admin.services import AdminService
from neozen.core.oauth.client_service import OAuthClientService
from neozen.core.scim.models import SchemaUri
from neozen.storage.sqlalchemy.oauth_repositories import OAuthClientRepository
from tests.b_integration.serve.test_serve_provider import (
    ISSUER,
    PASSWORD,
    Provider,
    _hidden,
    _sign_in,
)

IDP = "idp"  # the provisioning client, as `scim_clients` names it
SCIM = "/scim/v2"


class ScimProvider(Provider):
    """The serve app, with SCIM for a client `idp` and one `other`."""

    def __init__(
        self,
        tmp_path: Path,
        *,
        scim_clients: tuple[str, ...] = (IDP,),
        db_url: str | None = None,
    ) -> None:
        super().__init__(tmp_path, db_url=db_url, scim_clients=scim_clients)
        self.app.on_startup.append(self._create_provisioning_clients)
        self.secrets: dict[str, str] = {}

    async def _create_provisioning_clients(self, app: Litestar) -> None:
        async with app.state.session_factory() as session:
            repository = OAuthClientRepository(session=session)
            clients = OAuthClientService(repository, PasswordHash.recommended())
            for name, scopes in ((IDP, ["scim"]), ("other", ["scim"]), ("noscope", [])):
                client, credentials = await clients.create_client(
                    name,
                    [],
                    allowed_scopes=scopes,
                    allowed_grant_types=["client_credentials"],
                )
                # A known id, for scim_clients: before any token exists.
                await repository.update_obj(client, client_id=name)
                self.secrets[name] = credentials.client_secret or ""
            await session.commit()


def _token(http: TestClient, provider: ScimProvider, client: str = IDP) -> str:
    answer = http.post(
        "/oauth/token",
        data={"grant_type": "client_credentials", "scope": "scim"}
        if client != "noscope"
        else {"grant_type": "client_credentials"},
        auth=(client, provider.secrets[client]),
    )
    assert answer.status_code == 200, answer.text
    return answer.json()["access_token"]


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _user(user_name: str, **extra: Any) -> dict[str, Any]:
    return {"schemas": [SchemaUri.USER.value], "userName": user_name, **extra}


def _patch(**value: Any) -> dict[str, Any]:
    return {
        "schemas": [SchemaUri.PATCH_OP.value],
        "Operations": [{"op": "replace", "value": value}],
    }


def test_an_identity_provider_provisions_then_deprovisions_a_user(
    tmp_path: Path,
) -> None:
    provider = ScimProvider(tmp_path)
    with TestClient(provider.app, base_url=ISSUER) as http:
        auth = _auth(_token(http, provider))

        created = http.post(
            f"{SCIM}/Users",
            json=_user("Bob@Example.com", password="a long enough password"),
            headers=auth,
        )
        assert created.status_code == 201, created.text
        assert created.headers["content-type"].startswith("application/scim+json")
        user = created.json()
        assert (user["userName"], user["active"]) == ("bob@example.com", True)
        assert "password" not in user
        # An application keyed by UUIDs can use the id for its own record.
        assert str(UUID(user["id"])) == user["id"]
        assert user["meta"]["location"] == f"{ISSUER}{SCIM}/Users/{user['id']}"

        # Bob signs in with the password the identity provider set.
        page = http.get("/signin")
        signed_in = http.post(
            "/signin",
            data={
                **_hidden(page.text),
                "email": "bob@example.com",
                "password": "a long enough password",
            },
            follow_redirects=False,
        )
        assert signed_in.headers["location"] == "/"

        found = http.get(
            f"{SCIM}/Users",
            params={"filter": 'userName eq "BOB@example.com"'},
            headers=auth,
        ).json()
        assert [r["id"] for r in found["Resources"]] == [user["id"]]

        # Entra ID's deprovisioning: a PATCH, then (much later) a DELETE.
        patched = http.patch(
            f"{SCIM}/Users/{user['id']}",
            json={
                "schemas": [SchemaUri.PATCH_OP.value],
                "Operations": [{"op": "Replace", "path": "active", "value": "False"}],
            },
            headers=auth,
        )
        assert patched.json()["active"] is False
        assert (
            http.delete(f"{SCIM}/Users/{user['id']}", headers=auth).status_code == 204
        )
        after = http.get(f"{SCIM}/Users/{user['id']}", headers=auth).json()

    assert after["active"] is False  # deactivated, not deleted


def _with_roles(provider: ScimProvider, *grants: tuple[str, str]) -> None:
    """Give each (subject, role) at startup; "owner" is a role with `*:*`."""

    async def assign(app: Litestar) -> None:
        async with app.state.session_factory() as session:
            service = AdminService(session)
            await service.ensure_builtin_roles()
            await service.role_service.create_role("owner", permissions=["*:*"])
            await service.role_service.create_role(
                "lead", permissions=[], includes=["admin"]
            )
            for subject_id, role in grants:
                if await service.subject_repo.get_one_or_none(id=subject_id) is None:
                    await service.subject_repo.create(
                        id=subject_id, email=f"{subject_id}@example.com"
                    )
                await service.role_service.assign_role(subject_id, role)
            await session.commit()

    provider.app.on_startup.append(assign)


ALICE = f"{SCIM}/Users/alice"


@pytest.mark.parametrize("role", ["superuser", "admin", "owner", "lead"])
@pytest.mark.parametrize(
    "change",
    [
        pytest.param({"password": "chosen by the directory"}, id="password"),
        pytest.param({"userName": "evil@example.com"}, id="email"),
    ],
)
def test_a_directory_cannot_take_an_administrator_over(
    tmp_path: Path, role: str, change: dict[str, str]
) -> None:
    provider = ScimProvider(tmp_path)
    _with_roles(provider, ("alice", role))
    with TestClient(provider.app, base_url=ISSUER) as http:
        auth = _auth(_token(http, provider))
        user = _user("alice@example.com") | change
        put = http.put(ALICE, json=user, headers=auth)
        patch = http.patch(ALICE, json=_patch(**change), headers=auth)
        # A sync that changes nothing goes through.
        same = http.put(ALICE, json=_user("Alice@example.com"), headers=auth)
        signed_in = _sign_in(http, PASSWORD)

    assert (put.status_code, patch.status_code) == (403, 403)
    assert same.status_code == 200
    assert same.json()["userName"] == "alice@example.com"
    assert signed_in.headers["location"] == "/"


def test_a_directory_deactivates_an_administrator_for_good(tmp_path: Path) -> None:
    provider = ScimProvider(tmp_path)
    _with_roles(provider, ("alice", "superuser"), ("bob", "superuser"))
    with TestClient(provider.app, base_url=ISSUER) as http:
        auth = _auth(_token(http, provider))
        left = http.patch(ALICE, json=_patch(active=False), headers=auth)
        back = http.patch(ALICE, json=_patch(active=True), headers=auth)
        after = http.get(ALICE, headers=auth).json()

    assert (left.status_code, left.json()["active"]) == (200, False)
    assert back.status_code == 403
    assert after["active"] is False


@pytest.mark.parametrize("how", ["patch", "delete"])
def test_a_directory_cannot_remove_the_last_superadmin(
    tmp_path: Path, how: str
) -> None:
    provider = ScimProvider(tmp_path)
    _with_roles(provider, ("alice", "superuser"), ("bob", "admin"))
    with TestClient(provider.app, base_url=ISSUER) as http:
        auth = _auth(_token(http, provider))
        refused = (
            http.delete(ALICE, headers=auth)
            if how == "delete"
            else http.patch(ALICE, json=_patch(active=False), headers=auth)
        )
        after = http.get(ALICE, headers=auth).json()

    assert refused.status_code == 403
    assert "last active superadmin" in refused.json()["detail"]
    assert after["active"] is True


def test_a_replace_keeps_the_id_and_checks_the_email(tmp_path: Path) -> None:
    provider = ScimProvider(tmp_path)
    with TestClient(provider.app, base_url=ISSUER) as http:
        auth = _auth(_token(http, provider))
        user = http.post(
            f"{SCIM}/Users", json=_user("c@example.com"), headers=auth
        ).json()

        replaced = http.put(
            f"{SCIM}/Users/{user['id']}", json=_user("d@example.com"), headers=auth
        )
        not_an_email = http.put(
            f"{SCIM}/Users/{user['id']}", json=_user("carol"), headers=auth
        )
        taken = http.post(f"{SCIM}/Users", json=_user("D@example.com"), headers=auth)
        missing = http.get(f"{SCIM}/Users/nobody", headers=auth)

    assert (replaced.json()["id"], replaced.json()["userName"]) == (
        user["id"],
        "d@example.com",
    )
    assert not_an_email.status_code == 400
    assert not_an_email.json()["scimType"] == "invalidValue"
    assert taken.status_code == 409
    assert missing.status_code == 404


@pytest.mark.parametrize(
    "headers",
    [
        pytest.param({}, id="no token"),
        pytest.param({"Authorization": "Bearer nonsense"}, id="unknown token"),
        pytest.param({"Authorization": "Basic aWRwOnNlY3JldA=="}, id="basic auth"),
    ],
)
def test_no_valid_token_is_refused(tmp_path: Path, headers: dict[str, str]) -> None:
    with TestClient(ScimProvider(tmp_path).app, base_url=ISSUER) as http:
        refused = http.get(f"{SCIM}/Users", headers=headers)

    assert refused.status_code == 401
    assert refused.headers["www-authenticate"].startswith("Bearer")


@pytest.mark.parametrize("client", ["other", "noscope"])
def test_a_client_not_named_or_without_the_scope_is_refused(
    tmp_path: Path, client: str
) -> None:
    provider = ScimProvider(tmp_path)
    with TestClient(provider.app, base_url=ISSUER) as http:
        auth = _auth(_token(http, provider, client))
        listed = http.get(f"{SCIM}/Users", headers=auth)
        created = http.post(f"{SCIM}/Users", json=_user("e@example.com"), headers=auth)

    assert (listed.status_code, created.status_code) == (401, 401)


def test_discovery_says_users_groups_and_patch(tmp_path: Path) -> None:
    with TestClient(ScimProvider(tmp_path).app, base_url=ISSUER) as http:
        config = http.get(f"{SCIM}/ServiceProviderConfig").json()
        types = http.get(f"{SCIM}/ResourceTypes").json()

    assert config["patch"]["supported"] is True
    assert [t["name"] for t in types["Resources"]] == ["User", "Group"]


def test_without_scim_clients_nothing_is_mounted(tmp_path: Path) -> None:
    with TestClient(Provider(tmp_path).app, base_url=ISSUER) as http:
        assert http.get(f"{SCIM}/ServiceProviderConfig").status_code == 404
