"""SCIM users and groups on NeoZen's tables.

`SCIMSubjectAdapter` is the `neozen.core.scim.SubjectAdapter` of the SQL
storage: what an identity provider (Entra ID, Okta…) provisions becomes
a subject.

- `id` is the subject's, a UUID.
- `userName` is the subject's email, the address NeoZen signs it in
  with; `emails` is that one address.
- `active` is `is_active`. DELETE deactivates the subject rather than
  deleting it, so its grants and history stay; a deactivated subject
  signs nobody in, by cookie or by token. Its sessions end, and they end
  again when it is reactivated.
- A `password`, if the provider sends one, is hashed and replaces the
  subject's, and its sessions end; the same one again changes nothing.
- A new address isn't verified.
- An account that administers the installation can be deactivated,
  unless it is the last superadmin. Its password, its email and its
  reactivation are refused (403): whoever provisions could otherwise
  become it.
- The other attributes (names, `externalId`, phone numbers) have no
  column, and aren't kept.

`SCIMGroupAdapter` is the `neozen.core.scim.GroupAdapter`: the groups that
one directory keeps (`managed_by`), and no others.

- `id` is the group's, a UUID. `displayName` is its name, unique among the
  directory's. `externalId` is kept.
- `members` are subjects, by id. A group as a member is refused.
- DELETE deletes the group. The directory sending it again makes another,
  with another id.
"""

from __future__ import annotations

from datetime import UTC, datetime
from itertools import batched
from typing import TYPE_CHECKING, Any, NoReturn, cast

from advanced_alchemy.exceptions import IntegrityError
from email_validator import EmailNotValidError, validate_email
from sqlalchemy import CursorResult, exc, select, update

from neozen.core.authz.services import included_names
from neozen.core.factors.password import verify_hash
from neozen.core.groups import GroupService
from neozen.core.groups.service import GroupAlreadyExistsError
from neozen.core.scim.errors import (
    SCIMError,
    SCIMNotFoundError,
    SCIMUniquenessError,
    SCIMValidationError,
)
from neozen.core.scim.models import (
    Email,
    Group as SCIMGroup,
    GroupMember,
    Meta,
    User,
    is_storable,
)
from neozen.core.utils import ensure_utc, generate_id
from neozen.storage.base import DoesNotExist
from neozen.storage.sqlalchemy.factories import end_api_tokens, end_oauth_tokens
from neozen.storage.sqlalchemy.models import Group, GroupMembership, Session, Subject
from neozen.storage.sqlalchemy.repositories import (
    MAX_IDS,
    GroupMembershipRepository,
    GroupRepository,
)
from neozen.storage.sqlalchemy.superadmins import (
    LastSuperadminError,
    keep_a_superadmin,
    makes_superadmin,
    roles_in_force,
)

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping

    from pwdlib import PasswordHash

    from neozen.core.scim.patch import MembersPatch
    from neozen.storage.sqlalchemy.repositories import SubjectRepository
    from neozen.storage.sqlalchemy.superadmins import AnySession


class SCIMSubjectAdapter:
    """SCIM users as subjects; see the module's docstring for the mapping.

    `require_role` is the console's. Who holds it, ``superuser`` or a role
    granting ``*:*`` administers the installation.
    """

    def __init__(
        self,
        subjects: SubjectRepository,
        hasher: PasswordHash,
        *,
        require_role: str = "admin",
    ) -> None:
        self.subjects = subjects
        self.hasher = hasher
        self.require_role = require_role

    async def create(self, user: User) -> User:
        subject = await self.subjects.create(
            id=generate_id(),
            email=_email(user.user_name),
            is_active=user.active is not False,
            is_verified=False,
            **self._password(user),
        )
        return _to_scim(subject)

    async def get(self, user_id: str) -> User | None:
        subject = await self._subject(user_id)
        return None if subject is None else _to_scim(subject)

    async def get_by_username(self, user_name: str) -> User | None:
        try:
            subject = await self.subjects.get_one_by(email=user_name.lower())
        except DoesNotExist:
            return None
        return _to_scim(subject)

    async def update(self, user_id: str, user: User) -> User:
        subject = await self._existing(user_id)
        email = _email(user.user_name)
        active = user.active is not False
        if await self._administers(subject):
            if (
                user.password
                or email != subject.email
                or (active and not subject.is_active)
            ):
                msg = (
                    "This account administers the installation: its password, "
                    "email and reactivation aren't the directory's to change"
                )
                raise SCIMError(msg, status=403)
            if not active:
                await self._let_go(subject)
        password = await self._new_password(subject, user)
        # Only a person active before and after keeps them: one reactivated
        # before 0.13.1 could have kept them from its deactivation. A new
        # password ends the sessions, not the tokens, which scripts hold.
        left = not (active and subject.is_active)
        if password or left:
            await self._end_sessions(subject)
        if left:
            await end_api_tokens(self.subjects.session, subject.id)
            await end_oauth_tokens(self.subjects.session, subject.id)
        updated = await self.subjects.update_obj(
            subject,
            email=email,
            is_active=active,
            is_verified=subject.is_verified and email == subject.email,
            **password,
        )
        return _to_scim(updated)

    async def delete(self, user_id: str) -> None:
        subject = await self._existing(user_id)
        await self._let_go(subject)
        await self._end_sessions(subject)
        await end_api_tokens(self.subjects.session, subject.id)
        await end_oauth_tokens(self.subjects.session, subject.id)
        await self.subjects.update_obj(subject, is_active=False)

    async def _new_password(self, subject: Subject, user: User) -> dict[str, Any]:
        """The columns of the password sent, unless it is the one there is:
        a directory may send it again at each sync."""
        if user.password and subject.hashed_password is not None:
            same, _ = await verify_hash(
                self.hasher, user.password, subject.hashed_password
            )
            if same:
                return {}
        return self._password(user)

    async def _end_sessions(self, subject: Subject) -> None:
        await self.subjects.session.execute(
            update(Session)
            .where(Session.subject_id == subject.id, Session.revoked_at.is_(None))
            .values(revoked_at=datetime.now(UTC))
        )

    async def _administers(self, subject: Subject) -> bool:
        roles = await roles_in_force(self.subjects.session, subject.id)
        return any(
            self.require_role in {role.name, *included_names(role)}
            or makes_superadmin(role)
            for role in roles
        )

    async def _let_go(self, subject: Subject) -> None:
        try:
            await keep_a_superadmin(self.subjects.session, subject.id)
        except LastSuperadminError as e:
            raise SCIMError(str(e), status=403) from e

    async def list_all(self) -> list[User]:
        # ponytail: every subject, filtered by the service; SQL filters if a
        # directory grows past what one request reads comfortably.
        return [_to_scim(s) for s in await self.subjects.get_many_by()]

    def _password(self, user: User) -> dict[str, Any]:
        if not user.password:
            return {}
        return {
            "hashed_password": self.hasher.hash(user.password),
            "password_changed_at": datetime.now(UTC),
        }

    async def _subject(self, user_id: str) -> Subject | None:
        if not is_storable(user_id):
            return None
        try:
            return await self.subjects.get_one_by(id=user_id)
        except DoesNotExist:
            return None

    async def _existing(self, user_id: str) -> Subject:
        subject = await self._subject(user_id)
        if subject is None:
            msg = f"User {user_id} not found"
            raise SCIMNotFoundError(msg)
        return subject


def _email(user_name: str) -> str:
    """The subject's email: `userName`, which must be an address."""
    try:
        return validate_email(user_name, check_deliverability=False).normalized.lower()
    except EmailNotValidError as e:
        msg = f"userName must be an email address: {e}"
        raise SCIMValidationError(msg) from e


def _to_scim(subject: Subject) -> User:
    return User(
        id=subject.id,
        user_name=subject.email,
        active=subject.is_active,
        emails=[Email(value=subject.email, primary=True)],
        meta=_meta("User", subject),
    )


def _meta(resource_type: str, row: Subject | Group) -> Meta:
    return Meta(
        resource_type,
        created=ensure_utc(row.created_at),
        last_modified=ensure_utc(row.updated_at),
    )


class SCIMGroupAdapter:
    """SCIM groups as the groups `directory` keeps; see the module's docstring.

    `directory` is a name that whoever mounts SCIM gives, and that the
    groups keep in `managed_by`. Not a client's id: the directory's clients
    come and go, and share its groups.
    """

    def __init__(self, session: AnySession, directory: str) -> None:
        if not directory:
            msg = "A directory has a name: its groups are kept under it"
            raise ValueError(msg)
        self.session = session
        self.directory = directory
        self.groups = GroupRepository(session=session)
        self.service = GroupService(
            self.groups, GroupMembershipRepository(session=session)
        )

    async def create(self, group: SCIMGroup) -> SCIMGroup:
        _check_lengths(group.display_name, group.external_id)
        members = await self._subjects(m.value for m in group.members)
        try:
            created = await self.service.create_group(
                group.display_name,
                managed_by=self.directory,
                external_id=group.external_id,
            )
        except (GroupAlreadyExistsError, IntegrityError) as e:
            _raise_taken(e)
        await self.service.set_members(created.id, members, managed_by=self.directory)
        return _to_scim_group(created, members)

    async def get(self, group_id: str, *, members: bool = True) -> SCIMGroup | None:
        group = await self._group(group_id)
        if group is None:
            return None
        return _to_scim_group(
            group, (await self._members(group_id))[group_id] if members else ()
        )

    async def get_by_display_name(self, display_name: str) -> SCIMGroup | None:
        group = await self.service.get_group_by_name(
            display_name, managed_by=self.directory
        )
        return None if group is None else _to_scim_group(group)

    async def update(self, group_id: str, group: SCIMGroup) -> SCIMGroup:
        members = await self._subjects(m.value for m in group.members)
        await self._lock(group_id)
        changes = {"display_name": group.display_name}
        if group.external_id is not None:  # Okta's PUT leaves it out
            changes["external_id"] = group.external_id
        updated = await self._update(group_id, changes)
        await self.service.set_members(group_id, members, managed_by=self.directory)
        await self.session.refresh(updated)  # the members' change dates it
        return _to_scim_group(updated, members)

    async def patch(
        self, group_id: str, changes: Mapping[str, Any], members: MembersPatch
    ) -> None:
        # Whoever is added exists; someone removed may be long gone.
        added = await self._subjects(members.replace or members.add)
        await self._lock(group_id)
        if changes:
            await self._update(group_id, changes)
        if members.replace is not None:
            await self.service.set_members(group_id, added, managed_by=self.directory)
        elif members.add or members.remove:
            await self.service.change_members(
                group_id, add=added, remove=members.remove, managed_by=self.directory
            )

    async def delete(self, group_id: str) -> None:
        await self._lock(group_id)
        await self.service.delete_group(group_id, managed_by=self.directory)

    async def list_all(self, *, members: bool = True) -> list[SCIMGroup]:
        # ponytail: every group of the directory, filtered by the service; SQL
        # filters if one has more than a request reads comfortably.
        groups = await self.groups.get_many_by(managed_by=self.directory)
        found = await self._members() if members else {}
        return [_to_scim_group(group, found.get(group.id, ())) for group in groups]

    async def _update(self, group_id: str, changes: Mapping[str, Any]) -> Group:
        """The group, with these attributes; `update_group` removes an empty
        external id."""
        name = changes.get("display_name")
        external_id = changes.get("external_id")
        _check_lengths(name, external_id)
        try:
            return await self.service.update_group(
                group_id,
                name=name,
                external_id=(external_id or "") if "external_id" in changes else None,
                managed_by=self.directory,
            )
        except (GroupAlreadyExistsError, IntegrityError) as e:
            _raise_taken(e)

    async def _group(self, group_id: str) -> Group | None:
        """The group, if it is the directory's: others don't exist for it."""
        if not is_storable(group_id):
            return None
        group = await self.groups.get_by_id(group_id)
        if group is None or group.managed_by != self.directory:
            return None
        return group

    async def _lock(self, group_id: str) -> None:
        """Make other changes of the group wait, its deletion included."""
        statement = (
            update(Group)
            .where(Group.id == group_id, Group.managed_by == self.directory)
            .values(updated_at=Group.updated_at)
            .execution_options(synchronize_session=False)
        )
        locked = cast("CursorResult[Any]", await self.session.execute(statement))
        if locked.rowcount != 1:
            msg = f"Group {group_id} not found"
            raise SCIMNotFoundError(msg)

    async def _members(self, group_id: str | None = None) -> dict[str, list[str]]:
        """The members of one group, or of each of the directory's."""
        statement = (
            select(GroupMembership.group_id, GroupMembership.subject_id)
            .join(Group, Group.id == GroupMembership.group_id)
            .where(Group.managed_by == self.directory)
            .order_by(GroupMembership.subject_id)
        )
        found: dict[str, list[str]] = {}
        if group_id is not None:
            statement = statement.where(Group.id == group_id)
            found[group_id] = []
        for group, subject in await self.session.execute(statement):
            found.setdefault(group, []).append(subject)
        return found

    async def _subjects(self, ids: Iterable[str]) -> list[str]:
        """These ids, once each, if they are all subjects'."""
        wanted = sorted(set(ids))
        known: set[str] = set()
        for some in batched(wanted, MAX_IDS):
            statement = select(Subject.id).where(Subject.id.in_(some))
            known.update(await self.session.scalars(statement))
        if unknown := [subject for subject in wanted if subject not in known]:
            msg = f"A member must be a user: {', '.join(unknown[:5])}"
            raise SCIMValidationError(msg)
        return wanted


def _check_lengths(name: str | None, external_id: str | None) -> None:
    for attribute, value, column in (
        ("displayName", name, Group.name),
        ("externalId", external_id, Group.external_id),
    ):
        longest = column.type.length
        if value is not None and len(value) > longest:
            msg = f"{attribute} is longer than {longest} characters"
            raise SCIMValidationError(msg)


def _raise_taken(error: GroupAlreadyExistsError | IntegrityError) -> NoReturn:
    """The name or the externalId is another's, unless the database failed
    otherwise: the repository raises `IntegrityError` for all its failures."""
    if isinstance(error, IntegrityError) and not isinstance(
        error.__cause__, exc.IntegrityError
    ):
        raise error
    msg = "A group has the name, or the externalId, already"
    raise SCIMUniquenessError(msg) from error


def _to_scim_group(group: Group, members: Iterable[str] = ()) -> SCIMGroup:
    return SCIMGroup(
        id=group.id,
        display_name=group.name,
        external_id=group.external_id,
        members=[GroupMember(value=subject) for subject in members],
        meta=_meta("Group", group),
    )


__all__ = ["SCIMGroupAdapter", "SCIMSubjectAdapter"]
