"""`permitted`: a list's filter from the roles and policies that check a row."""

from __future__ import annotations

import typing
import uuid

import pytest
from sqlalchemy import ForeignKey, String, Uuid, create_engine, select
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column

from neozen.core.authz import (
    ANONYMOUS,
    HeldRole,
    OwnerPolicy,
    Policy,
    PolicyResult,
    Principal,
    Role,
    ScopeType,
    TokenGrant,
    decide,
    in_scopes,
    organization,
    resource,
)
from neozen.core.authz.testing import disagreements
from neozen.storage.sqlalchemy import permitted


class Base(DeclarativeBase):
    pass


class Project(Base):
    __tablename__ = "projects"
    id: Mapped[int] = mapped_column(primary_key=True)


class Issue(Base):
    __tablename__ = "issues"
    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id"))
    organization_id: Mapped[str] = mapped_column(String(36))
    author_id: Mapped[str] = mapped_column(String(36))
    assignee_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)


ASSIGNEE = uuid.uuid4()
ISSUES = [  # id, project, organization, author, assignee
    (1, 1, "a", "ann", None),
    (2, 2, "a", "bob", None),
    (3, 3, "b", "bob", None),
    (4, 3, "b", "cy", ASSIGNEE),
]


def issues() -> list[Issue]:
    return [
        Issue(
            id=i,
            project_id=project,
            organization_id=org,
            author_id=author,
            assignee_id=assignee,
        )
        for i, project, org, author, assignee in ISSUES
    ]


READER = Role(id="r", name="reader", permissions=frozenset(["issue:read"]))
ADMIN = Role(id="a", name="admin", permissions=frozenset(["*:*"]))
NOTHING = Role(id="n", name="nothing", permissions=frozenset(["wiki:read"]))
HELD: dict[Principal, list[HeldRole]] = {
    "committer": [HeldRole(READER, ScopeType.RESOURCE, "1", "project")],
    "member": [HeldRole(READER, ScopeType.ORGANIZATION, "b")],
    "on-issue-2": [HeldRole(READER, ScopeType.RESOURCE, "2", "issue")],
    "admin": [HeldRole(ADMIN)],
    "wiki": [HeldRole(NOTHING)],
    "bob": [],
    str(ASSIGNEE): [],
    ANONYMOUS: [],
}
POLICIES: list[Policy] = [
    OwnerPolicy(owner_attribute="author_id", allowed_actions={"issue:*"}),
    OwnerPolicy(owner_attribute="assignee_id", allowed_actions={"issue:read"}),
]
RESOURCES: dict[str, typing.Any] = {"issue": Issue.id, "project": Issue.project_id}


def scopes_of(issue: Issue) -> list[typing.Any]:
    return [
        resource("issue", str(issue.id)),
        resource("project", str(issue.project_id)),
        organization(issue.organization_id),
    ]


@pytest.fixture
def db() -> typing.Iterator[Session]:
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    with Session(engine) as session:
        session.add_all([Project(id=i) for i in (1, 2, 3)])
        session.add_all(issues())
        session.commit()
        yield session


def check(subject: Principal, issue: Issue, token: TokenGrant | None = None) -> bool:
    scopes = scopes_of(issue)
    held = in_scopes(HELD[subject], scopes)
    return decide(
        held, POLICIES, subject, "issue:read", issue, token=token, scopes=scopes
    ).allowed


def listed(
    db: Session, subject: Principal, token: TokenGrant | None = None
) -> set[int]:
    where = permitted(
        HELD[subject],
        POLICIES,
        subject,
        "issue:read",
        Issue,
        organization=Issue.organization_id,
        resources=RESOURCES,
        token=token,
    )
    return set(db.scalars(select(Issue.id).where(where)))


def test_the_list_and_the_check_agree(db: Session) -> None:
    """Roles on a project, in an organization, on an issue, everywhere;
    authors and assignees (a UUID column); an anonymous visitor."""
    rows = db.scalars(select(Issue)).all()
    assert len(rows) == len(ISSUES)

    found = disagreements(
        HELD, rows, check, lambda s: listed(db, s), key=lambda i: i.id
    )

    assert found == []
    assert listed(db, "committer") == {1}
    assert listed(db, "member") == {3, 4}
    assert listed(db, "on-issue-2") == {2}
    assert listed(db, "admin") == {1, 2, 3, 4}
    assert listed(db, "bob") == {2, 3}
    assert listed(db, str(ASSIGNEE)) == {4}
    assert listed(db, ANONYMOUS) == set()
    assert listed(db, "wiki") == set()


TOKENS = {
    "unbound": TokenGrant(frozenset({"issue:read"})),
    "for writing": TokenGrant(frozenset({"issue:write"})),
    "on project 3": TokenGrant(frozenset({"issue:*"}), bound=resource("project", "3")),
    "in organization a": TokenGrant(frozenset({"*:*"}), bound=organization("a")),
}


@pytest.mark.parametrize("token", TOKENS.values(), ids=TOKENS)
def test_the_list_and_the_check_agree_for_a_token(
    db: Session, token: TokenGrant
) -> None:
    rows = db.scalars(select(Issue)).all()

    found = disagreements(
        HELD,
        rows,
        lambda s, i: check(s, i, token),
        lambda s: listed(db, s, token),
        key=lambda i: i.id,
    )

    assert found == []


def test_a_token_lists_within_its_scopes_and_its_place(db: Session) -> None:
    assert listed(db, "admin", TOKENS["for writing"]) == set()
    assert listed(db, "admin", TOKENS["on project 3"]) == {3, 4}
    assert listed(db, "bob", TOKENS["in organization a"]) == {2}
    assert listed(db, "member", TOKENS["in organization a"]) == set()


def test_a_bound_token_needs_the_column_of_its_place() -> None:
    with pytest.raises(ValueError, match="column of its place"):
        permitted(
            HELD["admin"],
            POLICIES,
            "admin",
            "issue:read",
            Issue,
            resources=RESOURCES,
            token=TOKENS["in organization a"],
        )


def test_an_owner_policy_for_other_actions_adds_nothing(db: Session) -> None:
    where = permitted(
        [],
        POLICIES,
        str(ASSIGNEE),
        "issue:close",
        Issue,
        organization=Issue.organization_id,
        resources=RESOURCES,
    )

    assert set(db.scalars(select(Issue.id).where(where))) == set()


def test_an_id_the_column_cant_hold_owns_nothing(db: Session) -> None:
    """An integer column, a subject id that isn't a number."""
    owner = OwnerPolicy(owner_attribute="project_id")

    where = permitted([], [owner], "bob", "issue:read", Issue)

    assert set(db.scalars(select(Issue.id).where(where))) == set()


class Blocked:
    def evaluate(
        self,
        subject_id: Principal,
        action: str,
        resource: typing.Any | None = None,
        context: dict[str, typing.Any] | None = None,
    ) -> PolicyResult:
        return PolicyResult.DENY


def test_a_policy_without_a_sql_form_needs_rows_checked_after(db: Session) -> None:
    with pytest.raises(ValueError, match="Blocked has no SQL form"):
        permitted(HELD["admin"], [Blocked()], "admin", "issue:read", Issue)

    where = permitted(
        HELD["committer"],
        [Blocked()],
        "committer",
        "issue:read",
        Issue,
        checked_after=True,
        organization=Issue.organization_id,
        resources=RESOURCES,
    )
    assert set(db.scalars(select(Issue.id).where(where))) == {1}


def test_disagreements_name_each_side() -> None:
    found = disagreements(
        ["s"], [1, 2], lambda _, row: row == 1, lambda _: {2}, key=lambda row: row
    )

    assert [(d.row, d.allowed) for d in found] == [(1, True), (2, False)]
