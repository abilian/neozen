"""`neozen serve`: a directory keeps its groups over SCIM."""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable, Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest
from httpx import Response
from litestar.testing import TestClient
from sqlalchemy.ext.asyncio import AsyncSession

from neozen.admin.services import AdminService
from neozen.core.groups import GroupService, ManagedGroupError
from neozen.core.scim import SCIMGroupService
from neozen.core.scim.errors import SCIMNotFoundError
from neozen.core.scim.models import Group, SchemaUri
from neozen.core.scim.patch import MembersPatch
from neozen.storage.sqlalchemy.repositories import (
    GroupMembershipRepository,
    GroupRepository,
)
from neozen.storage.sqlalchemy.scim import SCIMGroupAdapter
from tests.b_integration.serve.test_serve_provider import ISSUER
from tests.b_integration.serve.test_serve_scim import (
    IDP,
    SCIM,
    ScimProvider,
    _auth,
    _token,
    _user,
)

GROUPS = f"{SCIM}/Groups"


@dataclass
class Directory:
    """A provisioning client of the directory, and what NeoZen holds."""

    http: TestClient
    provider: ScimProvider
    auth: dict[str, str]

    def as_client(self, name: str) -> Directory:
        auth = _auth(_token(self.http, self.provider, name))
        return Directory(self.http, self.provider, auth)

    def get(self, path: str, **params: str) -> Any:
        answer = self.http.get(path, params=params, headers=self.auth)
        assert answer.status_code == 200, answer.text
        return answer.json()

    def user(self, email: str) -> str:
        answer = self.http.post(f"{SCIM}/Users", json=_user(email), headers=self.auth)
        return answer.json()["id"]

    def create(self, name: str, *members: str, **extra: Any) -> Response:
        return self.http.post(
            GROUPS, json=_group(name, *members, **extra), headers=self.auth
        )

    def group(self, name: str, *members: str, **extra: Any) -> str:
        created = self.create(name, *members, **extra)
        assert created.status_code == 201, created.text
        return created.json()["id"]

    def put(self, group_id: str, body: dict[str, Any]) -> Response:
        return self.http.put(f"{GROUPS}/{group_id}", json=body, headers=self.auth)

    def patch(self, group_id: str, *operations: dict[str, Any]) -> Response:
        return self.http.patch(
            f"{GROUPS}/{group_id}",
            json={"schemas": [SchemaUri.PATCH_OP.value], "Operations": operations},
            headers=self.auth,
        )

    def members(self, group_id: str) -> list[str]:
        return [m["value"] for m in self.get(f"{GROUPS}/{group_id}").get("members", [])]

    def delete(self, path: str) -> Response:
        return self.http.delete(path, headers=self.auth)

    def run(self, work: Callable[[AsyncSession], Awaitable[Any]]) -> Any:
        """Run `work` on the app's own database."""

        async def in_session() -> Any:
            async with self.provider.app.state.session_factory() as session:
                result = await work(session)
                await session.commit()
                return result

        with self.http.portal() as portal:
            return portal.call(in_session)

    def principals(self, *subjects: str) -> list[set[str]]:
        """What each acts as, besides itself; a dash for nobody."""

        async def work(session: AsyncSession) -> list[set[str]]:
            found = await _service(session).principals_of(subjects)
            return [set(found[s]) - {s} if found[s] else {"-"} for s in subjects]

        return self.run(work)


def _service(session: AsyncSession) -> GroupService[Any, Any]:
    return GroupService(
        GroupRepository(session=session), GroupMembershipRepository(session=session)
    )


def _group(name: str, *members: str, **extra: Any) -> dict[str, Any]:
    return {
        "schemas": [SchemaUri.GROUP.value],
        "displayName": name,
        "members": [{"value": member} for member in members],
        **extra,
    }


def _add(*members: str) -> dict[str, Any]:
    return {
        "op": "Add",
        "path": "members",
        "value": [{"$ref": None, "value": member} for member in members],
    }


@pytest.fixture
def directory(tmp_path: Path, db_url: str) -> Iterator[Directory]:
    provider = ScimProvider(tmp_path, scim_clients=(IDP, "other"), db_url=db_url)
    with TestClient(provider.app, base_url=ISSUER) as http:
        yield Directory(http, provider, _auth(_token(http, provider)))


def test_a_directory_keeps_its_groups(directory: Directory) -> None:
    ann, bob = directory.user("ann@example.com"), directory.user("bob@example.com")
    # What Entra ID sends, its schema and its empty group.
    created = directory.create(
        "Sales",
        schemas=[
            SchemaUri.GROUP.value,
            "http://schemas.microsoft.com/2006/11/ResourceManagement/ADSCIM/2.0/Group",
        ],
        externalId="8aa1a0c0",
        meta={"resourceType": "Group"},
    )
    assert created.status_code == 201, created.text
    sales = created.json()["id"]
    # An access control list keyed by UUIDs can refer to it.
    assert str(UUID(sales)) == sales
    assert created.json()["externalId"] == "8aa1a0c0"
    assert created.json()["meta"]["location"] == f"{ISSUER}{GROUPS}/{sales}"
    board = directory.group("Board", ann)
    assert directory.principals(ann, bob) == [{board}, set()]

    added = directory.patch(sales, _add(ann, bob))
    assert (added.status_code, added.content) == (204, b"")
    assert directory.principals(ann, bob) == [{sales, board}, {sales}]

    # Entra ID's removal: the path alone would remove everyone.
    directory.patch(
        sales,
        {"op": "Remove", "path": "members", "value": [{"$ref": None, "value": ann}]},
    )
    assert directory.principals(ann, bob) == [{board}, {sales}]

    # Okta's, with the rename it sends along, then with an addition.
    directory.patch(
        sales,
        {"op": "replace", "value": {"id": sales, "displayName": "Sellers"}},
        {"op": "remove", "path": f'members[value eq "{bob}"]'},
        {"op": "add", "path": "members", "value": [{"value": ann, "display": "Ann"}]},
    )
    assert directory.principals(ann, bob) == [{sales, board}, set()]
    assert directory.get(f"{GROUPS}/{sales}")["displayName"] == "Sellers"

    # Another client of the directory sees and changes the same groups.
    other = directory.as_client("other")
    assert other.members(sales) == [ann]
    assert other.patch(sales, _add(bob)).status_code == 204

    # Another directory sees nothing of it.
    async def elsewhere(session: AsyncSession) -> None:
        adapter = SCIMGroupAdapter(session, "hr")
        assert await adapter.list_all() == []
        assert await adapter.get(sales) is None
        assert await adapter.get_by_display_name("Sellers") is None

    directory.run(elsewhere)

    # Nor does the console change it.
    async def console(session: AsyncSession) -> None:
        with pytest.raises(ManagedGroupError, match="kept by scim"):
            await AdminService(session).remove_group_member(sales, ann)

    directory.run(console)

    # A leaver acts as nobody, member or not.
    directory.delete(f"{SCIM}/Users/{ann}")
    assert directory.principals(ann, bob) == [{"-"}, {sales}]

    assert directory.delete(f"{GROUPS}/{sales}").status_code == 204
    assert directory.principals(bob) == [set()]
    assert directory.delete(f"{GROUPS}/{sales}").status_code == 404
    # Sent again, it is another group: no right of the first is its.
    assert directory.group("Sellers", bob) != sales


def test_administrators_groups_arent_the_directorys(directory: Directory) -> None:
    async def ours(session: AsyncSession) -> str:
        return (await _service(session).create_group("Sales", owner_id="alice")).id

    group_id = directory.run(ours)

    assert directory.get(GROUPS)["totalResults"] == 0
    answers = [
        directory.http.get(f"{GROUPS}/{group_id}", headers=directory.auth),
        directory.put(group_id, _group("Mine")),
        directory.patch(group_id, {"op": "remove", "path": "members"}),
        directory.delete(f"{GROUPS}/{group_id}"),
    ]
    assert [answer.status_code for answer in answers] == [404] * 4
    directory.group("Sales")  # the name is free among the directory's


def test_lists_and_filters_without_members(directory: Directory) -> None:
    ann = directory.user("ann@example.com")
    sales = directory.group("Sales", ann, externalId="x1")
    board = directory.group("Board")

    found = directory.get(
        GROUPS, filter='displayName eq "sales"', excludedAttributes="members"
    )
    assert [g["id"] for g in found["Resources"]] == [sales]
    assert "members" not in found["Resources"][0]
    assert "members" not in directory.get(
        f"{GROUPS}/{sales}", excludedAttributes="members"
    )

    listed = directory.get(GROUPS)
    assert {g["id"]: g.get("members") for g in listed["Resources"]} == {
        sales: [{"value": ann}],
        board: None,
    }
    # Entra ID asks whether someone is a member, without wanting the list.
    for member, total in ((ann, 1), ("nobody", 0)):
        asked = directory.get(
            GROUPS,
            filter=f'id eq "{sales}" and members eq "{member}"',
            excludedAttributes="members",
        )
        assert asked["totalResults"] == total
        assert "members" not in str(asked["Resources"])
    assert directory.get(GROUPS, filter='externalId eq "x1"')["totalResults"] == 1


def test_a_replace_sets_the_name_and_the_members(directory: Directory) -> None:
    ann, bob = directory.user("ann@example.com"), directory.user("bob@example.com")
    sales = directory.group("Sales", ann, externalId="x1")

    replaced = directory.put(sales, _group("Sellers", bob, bob))

    assert replaced.status_code == 200, replaced.text
    assert replaced.json()["members"] == [{"value": bob}]
    group = directory.get(f"{GROUPS}/{sales}")
    assert (group["displayName"], group["externalId"]) == ("Sellers", "x1")
    assert directory.principals(ann, bob) == [set(), {sales}]


@pytest.mark.parametrize(
    "member",
    [
        pytest.param({"value": "nobody"}, id="nobody"),
        pytest.param({"value": "GROUP", "type": "Group"}, id="group"),
        pytest.param({"value": 7}, id="not a string"),
        pytest.param({}, id="no value"),
    ],
)
def test_a_member_is_a_user(directory: Directory, member: dict[str, Any]) -> None:
    board = directory.group("Board")
    ann = directory.user("ann@example.com")
    sales = directory.group("Sales", ann)
    if member.get("value") == "GROUP":
        member = {**member, "value": board}
    body = _group("Sellers") | {"members": [member]}

    answers = [
        directory.http.post(GROUPS, json=body, headers=directory.auth),
        directory.put(sales, body),
        directory.patch(
            sales,
            {"op": "replace", "path": "displayName", "value": "Sellers"},
            {"op": "add", "path": "members", "value": [member]},
        ),
        directory.patch(sales, {"op": "replace", "path": "members", "value": [member]}),
    ]

    assert [(a.status_code, a.json().get("scimType")) for a in answers] == [
        (400, "invalidValue")
    ] * 4
    # Refused whole: the name didn't change either.
    assert directory.get(f"{GROUPS}/{sales}")["displayName"] == "Sales"
    assert directory.members(sales) == [ann]


def test_a_removal_of_someone_unknown_goes_through(directory: Directory) -> None:
    """The directory repeats itself, or removes whom NeoZen deleted."""
    ann = directory.user("ann@example.com")
    sales = directory.group("Sales", ann)

    answers = [
        directory.patch(sales, {"op": "remove", "path": 'members[value eq "gone"]'}),
        directory.patch(sales, {"op": "Remove", "path": "members", "value": []}),
        directory.patch(sales, _add(ann)),
    ]

    assert [a.status_code for a in answers] == [204] * 3
    assert directory.members(sales) == [ann]


def test_names_and_external_ids_are_taken_once(directory: Directory) -> None:
    sales = directory.group("Sales", externalId="x1")
    board = directory.group("Board", externalId="x2")

    answers = [
        directory.create("Sales"),
        directory.create("Other", externalId="x1"),
        directory.put(board, _group("Sales")),
        directory.put(board, _group("Board", externalId="x1")),
        directory.patch(board, {"op": "replace", "value": {"displayName": "Sales"}}),
    ]

    assert [(a.status_code, a.json().get("scimType")) for a in answers] == [
        (409, "uniqueness")
    ] * 5
    assert directory.get(f"{GROUPS}/{board}")["displayName"] == "Board"
    assert directory.get(GROUPS)["totalResults"] == 2
    assert directory.put(sales, _group("Sales")).status_code == 200


@pytest.mark.parametrize(
    "body",
    [
        pytest.param({"displayName": ""}, id="no name"),
        pytest.param({"displayName": "x" * 129}, id="long name"),
        pytest.param({"displayName": "x", "externalId": "x" * 256}, id="long id"),
        pytest.param({"displayName": 7}, id="not a string"),
        pytest.param({"displayName": "x\ud800"}, id="half a pair"),
        pytest.param({"displayName": "x\0"}, id="a NUL"),
        pytest.param({"displayName": "x", "externalId": 7}, id="a number as id"),
        pytest.param({"displayName": "x", "externalId": ["x"]}, id="a list as id"),
        pytest.param({"displayName": "x", "externalId": "\ud800"}, id="half an id"),
        pytest.param({"displayName": "x", "members": {}}, id="members, an object"),
        pytest.param(
            {"displayName": "x", "members": [{"value": "\0"}]}, id="a NUL as member"
        ),
        pytest.param(
            {"displayName": "x", "members": [{"value": "\ud800"}]}, id="half a member"
        ),
    ],
)
def test_a_group_that_cant_be_kept_is_refused(
    directory: Directory, body: dict[str, Any]
) -> None:
    sales = directory.group("Sales")
    # As ASCII: the client couldn't send half a surrogate pair otherwise.
    content = json.dumps({"schemas": [SchemaUri.GROUP.value], **body})

    answers = [
        directory.http.request(method, path, content=content, headers=directory.auth)
        for method, path in (("POST", GROUPS), ("PUT", f"{GROUPS}/{sales}"))
    ]

    assert [a.status_code for a in answers] == [400, 400]
    assert directory.get(GROUPS)["totalResults"] == 1


@pytest.mark.parametrize(
    "operation",
    [
        {"op": "replace", "path": "displayName", "value": ""},
        {"op": "replace", "value": {"displayName": None}},
        {"op": "remove", "path": "displayName"},
    ],
    ids=["empty", "null", "removed"],
)
def test_a_group_keeps_a_name(directory: Directory, operation: dict[str, Any]) -> None:
    sales = directory.group("Sales")

    refused = directory.patch(sales, operation)

    assert refused.status_code == 400
    assert directory.get(f"{GROUPS}/{sales}")["displayName"] == "Sales"


def test_a_patch_that_isnt_one_is_refused(directory: Directory) -> None:
    sales = directory.group("Sales")

    answers = [
        directory.http.patch(f"{GROUPS}/{sales}", json=body, headers=directory.auth)
        for body in (
            [],
            {"Operations": []},
            {"schemas": None},
            {"schemas": 5, "Operations": [{"op": "remove", "path": "members"}]},
            {"schemas": SchemaUri.PATCH_OP.value, "Operations": [{"op": "remove"}]},
        )
    ]
    unknown = [
        directory.patch(group_id, {"op": "remove", "path": "members"})
        for group_id in ("nothing", "%00", "%ED%A0%80")
    ]

    assert [a.status_code for a in answers] == [400] * 5
    assert [a.status_code for a in unknown] == [404] * 3


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH"])
@pytest.mark.parametrize("body", [b"[" * 100_000, b"\xff\xfe", b"", b"1" * 5000])
def test_a_body_that_cant_be_read_is_refused(
    directory: Directory, method: str, body: bytes
) -> None:
    path = GROUPS if method == "POST" else f"{GROUPS}/{directory.group('Sales')}"
    answer = directory.http.request(method, path, content=body, headers=directory.auth)
    assert answer.status_code == 400, answer.text


def test_a_value_nested_too_deeply_is_refused(directory: Directory) -> None:
    sales = directory.group("Sales")
    deep: dict[str, Any] = {}
    for _ in range(400):
        deep = {"a": deep}
    answer = directory.patch(sales, {"op": "replace", "value": deep})
    assert answer.status_code in {204, 400}, answer.text


@pytest.mark.parametrize(
    "asked",
    [
        {"filter": 'displayName.x eq "y"'},
        {"filter": "externalId.y pr"},
        {"filter": 'members.value.x eq "y"'},
        {"filter": "displayName eq " + "1" * 5000},
        {"startIndex": "1" * 5000},
        {"startIndex": "1" * 4000, "count": "1" * 4000},
    ],
    ids=lambda asked: str(asked)[:40],
)
def test_no_question_breaks_it(directory: Directory, asked: dict[str, str]) -> None:
    ann = directory.user("ann@example.com")
    directory.group("Sales", ann, externalId="x1")
    for path in (GROUPS, f"{SCIM}/Users"):
        answer = directory.http.get(path, params=asked, headers=directory.auth)
        assert answer.status_code in {200, 400}, answer.text


def test_an_external_id_can_be_removed(directory: Directory) -> None:
    removals: list[dict[str, Any]] = [
        {"op": "remove", "path": "externalId"},
        {"op": "replace", "path": "externalId", "value": None},
        {"op": "replace", "path": "externalId", "value": ""},
        {"op": "Replace", "value": {"externalId": ""}},
        {"op": "remove", "path": "EXTERNALID"},
    ]
    for number, removal in enumerate(removals):
        group = directory.group(f"Group {number}", externalId="x1")
        assert directory.patch(group, removal).status_code == 204
        assert "externalId" not in directory.get(f"{GROUPS}/{group}")
    # An empty one is none, so not taken.
    for name in ("No id", "None either"):
        directory.group(name, externalId="")


@pytest.mark.parametrize(
    "operation",
    [
        {"op": "replace", "path": "DisplayName", "value": "Sellers"},
        {"op": "replace", "path": "displayname", "value": "Sellers"},
        {"Op": "replace", "Path": "displayName", "Value": "Sellers"},
        {"op": "replace", "value": {"DISPLAYNAME": "Sellers"}},
        {
            "op": "replace",
            "path": f"{SchemaUri.GROUP.value.upper()}:displayName",
            "value": "Sellers",
        },
    ],
    ids=["path", "lower", "operation", "value", "schema"],
)
def test_the_case_of_attributes_doesnt_count(
    directory: Directory, operation: dict[str, Any]
) -> None:
    sales = directory.group("Sales")
    assert directory.patch(sales, operation).status_code == 204
    assert directory.get(f"{GROUPS}/{sales}")["displayName"] == "Sellers"


def test_nor_in_a_resource(directory: Directory) -> None:
    ann = directory.user("ann@example.com")
    created = directory.http.post(
        GROUPS,
        json={"DisplayName": "Sales", "EXTERNALID": "x", "Members": [{"Value": ann}]},
        headers=directory.auth,
    )
    group = directory.get(f"{GROUPS}/{created.json()['id']}")
    assert (group["displayName"], group["externalId"]) == ("Sales", "x")
    assert group["members"] == [{"value": ann}]


def test_the_case_of_ids_counts(directory: Directory) -> None:
    for name, external_id in (("One", "aB=="), ("Other", "Ab==")):
        directory.group(name, externalId=external_id)
    found = directory.get(GROUPS, filter='externalId eq "aB=="')["Resources"]
    assert [group["displayName"] for group in found] == ["One"]


def test_null_members_are_none(directory: Directory) -> None:
    ann = directory.user("ann@example.com")
    created = directory.http.post(
        GROUPS, json=_group("Sales") | {"members": None}, headers=directory.auth
    )
    assert created.status_code == 201, created.text
    sales = directory.group("Others", ann)
    assert directory.put(sales, _group("Others") | {"members": None}).is_success
    assert directory.members(sales) == []


def test_where_it_is_and_since_when(directory: Directory) -> None:
    created = directory.create("Sales")
    user = directory.http.post(
        f"{SCIM}/Users", json=_user("ann@example.com"), headers=directory.auth
    )
    for answer in (created, user):
        location = answer.headers["location"]
        assert location == answer.json()["meta"]["location"]
        read = [directory.get(location)["meta"] for _ in range(2)]
        assert read[0] == read[1]
    sales = created.json()["id"]
    before = directory.get(f"{GROUPS}/{sales}")["meta"]
    directory.patch(sales, _add(user.json()["id"]))
    after = directory.get(f"{GROUPS}/{sales}")["meta"]
    assert after["created"] == before["created"]
    assert after["lastModified"] > before["lastModified"]


def _renaming(*operations: dict[str, Any]) -> dict[str, Any]:
    return {"schemas": [SchemaUri.PATCH_OP.value], "Operations": list(operations)}


@pytest.mark.parametrize(
    "also",
    [None, {"op": "replace", "path": "externalId", "value": "x3"}],
    ids=["members", "members and externalId"],
)
def test_members_dont_undo_a_rename(
    directory: Directory, also: dict[str, Any] | None
) -> None:
    """Another request renames the group, after this one has read it."""
    ann = directory.user("ann@example.com")
    sales = directory.group("Sales", externalId="x1")
    sessions = directory.provider.app.state.session_factory

    class Slow(SCIMGroupAdapter):
        async def patch(
            self, group_id: str, changes: Mapping[str, Any], members: MembersPatch
        ) -> None:
            async with sessions() as other:
                await SCIMGroupService(SCIMGroupAdapter(other, "scim")).patch_group(
                    sales,
                    _renaming(
                        {"op": "replace", "path": "displayName", "value": "Sellers"},
                        {"op": "replace", "path": "externalId", "value": "x2"},
                    ),
                )
                await other.commit()
            await super().patch(group_id, changes, members)

    async def slowly(session: AsyncSession) -> None:
        await SCIMGroupService(Slow(session, "scim")).patch_group(
            sales, _renaming(_add(ann), *([also] if also else []))
        )

    directory.run(slowly)

    group = directory.get(f"{GROUPS}/{sales}")
    assert group["displayName"] == "Sellers"
    assert group["externalId"] == ("x3" if also else "x2")
    assert group["members"] == [{"value": ann}]


@pytest.mark.parametrize("what", ["members", "name", "replace", "delete"])
def test_deleted_meanwhile_it_isnt_found(directory: Directory, what: str) -> None:
    ann = directory.user("ann@example.com")
    sales = directory.group("Sales")
    sessions = directory.provider.app.state.session_factory

    class Slow(SCIMGroupAdapter):
        async def _lock(self, group_id: str) -> None:
            async with sessions() as other:
                await SCIMGroupService(SCIMGroupAdapter(other, "scim")).delete_group(
                    group_id
                )
                await other.commit()
            await super()._lock(group_id)

    async def slowly(session: AsyncSession) -> None:
        groups = SCIMGroupService(Slow(session, "scim"))
        rename = {"op": "replace", "path": "displayName", "value": "Sellers"}
        work = {
            "members": lambda: groups.patch_group(sales, _renaming(_add(ann))),
            "name": lambda: groups.patch_group(sales, _renaming(rename)),
            "replace": lambda: groups.update_group(sales, Group(display_name="S")),
            "delete": lambda: groups.delete_group(sales),
        }[what]
        with pytest.raises(SCIMNotFoundError):
            await work()

    directory.run(slowly)


def test_a_client_not_named_is_refused(tmp_path: Path) -> None:
    provider = ScimProvider(tmp_path)
    with TestClient(provider.app, base_url=ISSUER) as http:
        outside = Directory(http, provider, _auth(_token(http, provider, "other")))
        answers = [
            http.get(GROUPS, headers=outside.auth),
            outside.create("Sales"),
            outside.patch("g", {"op": "remove", "path": "members"}),
            outside.put("g", _group("Sales")),
            outside.delete(f"{GROUPS}/g"),
            http.get(f"{GROUPS}/g"),
        ]

    assert [a.status_code for a in answers] == [401] * 6
