"""The console's roles that include roles."""

from __future__ import annotations

from litestar import Litestar

from neozen.admin.app import create_admin_app
from neozen.admin.config import AdminConfig
from neozen.admin.services import AdminService

from .conftest import SECRET_KEY, superadmin_client


async def _permissions(app: Litestar, name: str) -> set[str]:
    async with app.state.session_factory() as session:
        role = await AdminService(session).get_role(name)
        return set(role.get_permissions_list())


def test_a_toggle_reaches_the_roles_that_include_it(db_url: str) -> None:
    app = create_admin_app(AdminConfig(db_url=db_url, secret_key=SECRET_KEY))
    with superadmin_client(app) as client, client.portal() as portal:
        client.post("/roles/create", data={"name": "editor", "permissions": "a:read"})
        client.post("/roles/create", data={"name": "chief", "includes": "editor"})

        page = client.get("/roles/chief").text
        assert 'href="roles/editor"' in page

        client.post(
            "/permissions/toggle",
            data={"role_name": "editor", "permission": "a:write", "enabled": "true"},
        )

        assert portal.call(_permissions, app, "chief") == {"a:read", "a:write"}


def test_an_included_permission_cant_be_unticked(db_url: str) -> None:
    """It would stay, through the role that grants it."""
    app = create_admin_app(AdminConfig(db_url=db_url, secret_key=SECRET_KEY))
    with superadmin_client(app) as client, client.portal() as portal:
        client.post("/roles/create", data={"name": "editor", "permissions": "a:read"})
        client.post("/roles/create", data={"name": "chief", "includes": "editor"})

        cell = client.post(
            "/permissions/toggle",
            data={"role_name": "chief", "permission": "a:read", "enabled": "false"},
        )

        assert "From an included role" in cell.text
        assert portal.call(_permissions, app, "chief") == {"a:read"}
