"""Main CLI entry point for NeoZen.

Provides commands for:
- subject: Manage subjects (create, list)
- client: Manage OAuth clients (create, list)
"""

from __future__ import annotations

import argparse
import contextlib
import sys
from importlib.metadata import version

from neozen.cli.commands import (
    client,
    config,
    data,
    db,
    group,
    role,
    serve as serve_cmd,
    subject,
    token,
)

# What add_subparsers returns.
type _Subparsers = argparse._SubParsersAction[argparse.ArgumentParser]


def create_parser() -> argparse.ArgumentParser:
    """Create the main argument parser."""
    parser = argparse.ArgumentParser(
        prog="neozen",
        description="NeoZen Authentication CLI",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  neozen subject create -e user@example.com
  neozen subject list
  neozen client create --name myapp -r https://app.com/callback -c
  neozen client list
  neozen client show <client_id>
  neozen client rotate-secret <client_id>
  neozen client deactivate <client_id>
  neozen role init
  neozen role create -n editor -p post:read -p post:write
  neozen role assign -s user123 -r editor
  neozen role show-subject user123
  neozen token issue -s user123 -n backup --prefix myapp_ --scope reports:read
  neozen token list -s user123
  neozen token revoke <token_id>
  neozen config init
  neozen config validate
  neozen config show
  neozen data dump --output backup.json
  neozen data restore --input backup.json
  neozen data populate --count 50
  neozen db upgrade
  neozen serve
  neozen serve --host 0.0.0.0 --port 8000
""",
    )

    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {version('neozen')}",
    )

    subparsers = parser.add_subparsers(
        dest="command",
        title="commands",
        description="Available commands",
    )

    _add_subject_command(subparsers)
    _add_client_command(subparsers)
    _add_role_command(subparsers)
    _add_group_command(subparsers)
    _add_token_command(subparsers)
    _add_config_command(subparsers)
    _add_data_command(subparsers)
    _add_db_command(subparsers)
    _add_serve_command(subparsers)

    return parser


def _add_subject_command(subparsers: _Subparsers) -> None:
    """Subject command."""
    subject_parser = subparsers.add_parser(
        "subject",
        help="Manage subjects",
        description="Create and manage authentication subjects.",
    )
    subject_subparsers = subject_parser.add_subparsers(
        dest="subcommand",
        title="subcommands",
    )

    # subject create
    subject_create = subject_subparsers.add_parser(
        "create",
        help="Create a new subject",
    )
    subject_create.add_argument(
        "--email",
        "-e",
        required=True,
        help="Email address for the subject",
    )
    subject_create.add_argument(
        "--password-stdin",
        action="store_true",
        help="Read the password from standard input (prompted otherwise)",
    )
    # Refused with a pointer: a password in argv shows in history and `ps`.
    subject_create.add_argument("--password", "-p", help=argparse.SUPPRESS)
    subject_create.add_argument(
        "--username",
        "-u",
        help="Optional username",
    )
    subject_create.set_defaults(func=subject.create)

    # subject list
    subject_list = subject_subparsers.add_parser(
        "list",
        help="List all subjects",
    )
    subject_list.add_argument(
        "--format",
        "-f",
        choices=["table", "json"],
        default="table",
        help="Output format (default: table)",
    )
    subject_list.set_defaults(func=subject.list_subjects)


def _add_client_command(subparsers: _Subparsers) -> None:
    """Client command."""
    client_parser = subparsers.add_parser(
        "client",
        help="Manage OAuth clients",
        description="Create and manage OAuth 2.1 clients.",
    )
    client_subparsers = client_parser.add_subparsers(
        dest="subcommand",
        title="subcommands",
    )

    # client create
    client_create = client_subparsers.add_parser(
        "create",
        help="Create a new OAuth client",
    )
    client_create.add_argument(
        "--name",
        "-n",
        required=True,
        help="Client name",
    )
    client_create.add_argument(
        "--redirect-uri",
        "-r",
        action="append",
        dest="redirect_uris",
        help="Redirect URI (can be specified multiple times)",
    )
    client_create.add_argument(
        "--confidential",
        "-c",
        action="store_true",
        help="Create a confidential client (with client secret)",
    )
    client_create.add_argument(
        "--scope",
        "-s",
        action="append",
        dest="scopes",
        help="Allowed scope (can be specified multiple times)",
    )
    client_create.add_argument(
        "--grant-type",
        "-g",
        action="append",
        dest="grant_types",
        help="Allowed grant type (default: authorization_code refresh_token)",
    )
    client_create.add_argument(
        "--backchannel-logout-uri",
        help="Where the client receives logout tokens when its users sign out",
    )
    client_create.set_defaults(func=client.create)

    # client list
    client_list = client_subparsers.add_parser(
        "list",
        help="List all OAuth clients",
    )
    client_list.add_argument(
        "--format",
        "-f",
        choices=["table", "json"],
        default="table",
        help="Output format (default: table)",
    )
    client_list.set_defaults(func=client.list_clients)

    # client show
    client_show = client_subparsers.add_parser(
        "show",
        help="Show OAuth client details",
    )
    client_show.add_argument(
        "client_id",
        help="Client ID to show",
    )
    client_show.set_defaults(func=client.show)

    # client rotate-secret
    client_rotate = client_subparsers.add_parser(
        "rotate-secret",
        help="Rotate client secret",
    )
    client_rotate.add_argument(
        "client_id",
        help="Client ID to rotate secret for",
    )
    client_rotate.set_defaults(func=client.rotate_secret)

    # client deactivate
    client_deactivate = client_subparsers.add_parser(
        "deactivate",
        help="Deactivate an OAuth client",
    )
    client_deactivate.add_argument(
        "client_id",
        help="Client ID to deactivate",
    )
    client_deactivate.set_defaults(func=client.deactivate)

    # client activate
    client_activate = client_subparsers.add_parser(
        "activate",
        help="Activate an OAuth client",
    )
    client_activate.add_argument(
        "client_id",
        help="Client ID to activate",
    )
    client_activate.set_defaults(func=client.activate)


def _add_role_command(subparsers: _Subparsers) -> None:
    """Role command."""
    role_parser = subparsers.add_parser(
        "role",
        help="Manage authorization roles",
        description="Create and manage RBAC roles and assignments.",
    )
    role_subparsers = role_parser.add_subparsers(
        dest="subcommand",
        title="subcommands",
    )

    # role create
    role_create = role_subparsers.add_parser(
        "create",
        help="Create a new role",
    )
    role_create.add_argument(
        "--name",
        "-n",
        required=True,
        help="Role name",
    )
    role_create.add_argument(
        "--permission",
        "-p",
        action="append",
        dest="permissions",
        help="Permission string (e.g., 'user:read'). Can be repeated.",
    )
    role_create.add_argument(
        "--description",
        "-d",
        help="Role description",
    )
    role_create.set_defaults(func=role.create)

    # role list
    role_list = role_subparsers.add_parser(
        "list",
        help="List all roles",
    )
    role_list.add_argument(
        "--format",
        "-f",
        choices=["table", "json"],
        default="table",
        help="Output format (default: table)",
    )
    role_list.set_defaults(func=role.list_roles)

    # role delete
    role_delete = role_subparsers.add_parser(
        "delete",
        help="Delete a role",
    )
    role_delete.add_argument(
        "name",
        help="Role name to delete",
    )
    role_delete.set_defaults(func=role.delete)

    # role assign
    role_assign = role_subparsers.add_parser(
        "assign",
        help="Assign a role to a subject",
    )
    role_assign.add_argument(
        "--subject",
        "-s",
        required=True,
        dest="subject_id",
        help="Subject ID to assign role to",
    )
    role_assign.add_argument(
        "--role",
        "-r",
        required=True,
        help="Role name to assign",
    )
    role_assign.add_argument(
        "--scope-type",
        choices=["global", "organization", "resource", "team"],
        default="global",
        help="Scope type (default: global)",
    )
    role_assign.add_argument(
        "--scope-id",
        help="Scope ID (required for any scope but global)",
    )
    role_assign.add_argument(
        "--resource-type",
        help="Kind of resource, as the application names it (resource scopes)",
    )
    role_assign.set_defaults(func=role.assign)

    # role revoke
    role_revoke = role_subparsers.add_parser(
        "revoke",
        help="Revoke a role from a subject",
    )
    role_revoke.add_argument(
        "--subject",
        "-s",
        required=True,
        dest="subject_id",
        help="Subject ID to revoke role from",
    )
    role_revoke.add_argument(
        "--role",
        "-r",
        required=True,
        help="Role name to revoke",
    )
    role_revoke.add_argument(
        "--scope-type",
        choices=["global", "organization", "resource", "team"],
        default="global",
        help="Scope type (default: global)",
    )
    role_revoke.add_argument(
        "--scope-id",
        help="Scope ID (required for any scope but global)",
    )
    role_revoke.add_argument(
        "--resource-type",
        help="Kind of resource, as the application names it (resource scopes)",
    )
    role_revoke.set_defaults(func=role.revoke)

    # role show-subject
    role_show = role_subparsers.add_parser(
        "show-subject",
        help="Show roles for a subject",
    )
    role_show.add_argument(
        "subject_id",
        help="Subject ID to show roles for",
    )
    role_show.add_argument(
        "--format",
        "-f",
        choices=["table", "json"],
        default="table",
        help="Output format (default: table)",
    )
    role_show.set_defaults(func=role.show_subject)

    # role init
    role_init = role_subparsers.add_parser(
        "init",
        help="Initialize built-in roles",
    )
    role_init.set_defaults(func=role.init)


def _add_group_command(subparsers: _Subparsers) -> None:
    """Group command."""
    group_parser = subparsers.add_parser(
        "group",
        help="Groups that are workspaces, made organizations",
        description="Move a group that is a workspace to an organization.",
    )
    group_subparsers = group_parser.add_subparsers(
        dest="subcommand",
        title="subcommands",
    )

    to_organization = group_subparsers.add_parser(
        "to-organization",
        help="Make an organization of a group's members",
        description=(
            "Create an organization with the group's members: its owners own "
            "it, its admins get --admins-as. The group stays as it was; its "
            "roles and pending invitations are listed, to redo."
        ),
    )
    to_organization.add_argument("group_id", help="The group")
    to_organization.add_argument(
        "--slug", required=True, help="The organization's slug"
    )
    to_organization.add_argument(
        "--name", help="The organization's name (default: the group's)"
    )
    to_organization.add_argument(
        "--admins-as",
        metavar="ROLE",
        help="The role the group's admins get in the organization; without "
        "it, admins stop the command",
    )
    to_organization.set_defaults(func=group.to_organization)


def _add_token_command(subparsers: _Subparsers) -> None:
    """Token command."""
    token_parser = subparsers.add_parser(
        "token",
        help="Manage personal API tokens",
        description="Issue, list and revoke a person's API tokens.",
    )
    token_subparsers = token_parser.add_subparsers(
        dest="subcommand",
        title="subcommands",
    )

    token_issue = token_subparsers.add_parser(
        "issue",
        help="Issue a token; its secret is printed once, alone on stdout",
    )
    token_issue.add_argument(
        "--subject", "-s", required=True, dest="subject_id", help="Whose it is"
    )
    token_issue.add_argument(
        "--name", "-n", required=True, help="What its holder calls it"
    )
    token_issue.add_argument(
        "--prefix",
        required=True,
        help="What the application's tokens begin with, such as 'myapp_'",
    )
    token_issue.add_argument(
        "--scope",
        action="append",
        dest="scopes",
        help="A scope of the application's (can be repeated)",
    )
    token_issue.add_argument(
        "--expires-in",
        type=int,
        metavar="DAYS",
        help="Days until it expires (default: never)",
    )
    token_issue.set_defaults(func=token.issue)

    token_list = token_subparsers.add_parser(
        "list", help="List the tokens that still work"
    )
    token_list.add_argument(
        "--subject", "-s", dest="subject_id", help="Only this subject's"
    )
    token_list.add_argument(
        "--format",
        "-f",
        choices=["table", "json"],
        default="table",
        help="Output format (default: table)",
    )
    token_list.set_defaults(func=token.list_tokens)

    token_revoke = token_subparsers.add_parser("revoke", help="Revoke a token")
    token_revoke.add_argument("token_id", help="The token's ID, from list")
    token_revoke.set_defaults(func=token.revoke)


def _add_config_command(subparsers: _Subparsers) -> None:
    """Config command."""
    config_parser = subparsers.add_parser(
        "config",
        help="Configuration management",
        description="Validate, show, and generate configuration files.",
    )
    config_subparsers = config_parser.add_subparsers(
        dest="subcommand",
        title="subcommands",
    )

    # config validate
    config_validate = config_subparsers.add_parser(
        "validate",
        help="Validate configuration file",
    )
    config_validate.add_argument(
        "--config",
        "-c",
        dest="config_file",
        help="Path to configuration file",
    )
    config_validate.add_argument(
        "--skip-secret",
        action="store_true",
        help="Skip secret_key validation (for development)",
    )
    config_validate.set_defaults(func=config.validate_command)

    # config show
    config_show = config_subparsers.add_parser(
        "show",
        help="Show effective configuration",
    )
    config_show.add_argument(
        "--config",
        "-c",
        dest="config_file",
        help="Path to configuration file",
    )
    config_show.add_argument(
        "--section",
        "-s",
        help="Show only this section",
    )
    config_show.add_argument(
        "--show-secrets",
        action="store_true",
        help="Show secret values (not masked)",
    )
    config_show.set_defaults(func=config.show_command)

    # config path
    config_path = config_subparsers.add_parser(
        "path",
        help="Show configuration file path",
    )
    config_path.set_defaults(func=config.path_command)

    # config init
    config_init = config_subparsers.add_parser(
        "init",
        help="Generate template configuration file",
    )
    config_init.add_argument(
        "--output",
        "-o",
        default="neozen.toml",
        help="Output file path (default: neozen.toml)",
    )
    config_init.add_argument(
        "--minimal",
        action="store_true",
        help="Generate minimal configuration",
    )
    config_init.add_argument(
        "--force",
        "-f",
        action="store_true",
        help="Overwrite existing file",
    )
    config_init.set_defaults(func=config.init_command)


def _add_data_command(subparsers: _Subparsers) -> None:
    """Data command."""
    data_parser = subparsers.add_parser(
        "data",
        help="Data import/export and test data generation",
        description="Dump, restore, and populate the database.",
    )
    data_subparsers = data_parser.add_subparsers(
        dest="subcommand",
        title="subcommands",
    )

    # data dump
    data_dump = data_subparsers.add_parser(
        "dump",
        help="Back up every NeoZen table to JSON, secrets included",
    )
    data_dump.add_argument(
        "--output",
        "-o",
        help="Output file (default: stdout)",
    )
    data_dump.set_defaults(func=data.dump)

    # data restore
    data_restore = data_subparsers.add_parser(
        "restore",
        help="Restore from a JSON dump",
    )
    data_restore.add_argument(
        "--input",
        "-i",
        required=True,
        help="Input JSON file",
    )
    data_restore.set_defaults(func=data.restore)

    # data populate
    data_populate = data_subparsers.add_parser(
        "populate",
        help="Generate test data",
    )
    data_populate.add_argument(
        "--count",
        "-n",
        type=int,
        default=10,
        help="Number of test users to create (default: 10)",
    )
    data_populate.add_argument(
        "--yes",
        "-y",
        action="store_true",
        help="Don't ask first (the users' password is 'password123')",
    )
    data_populate.set_defaults(func=data.populate)


def _add_db_command(subparsers: _Subparsers) -> None:
    """Database schema command."""
    db_parser = subparsers.add_parser(
        "db",
        help="NeoZen's database: migrations, purging expired rows",
        description="Run NeoZen's migrations, in a database it may share, "
        "and delete the rows that expired.",
    )
    db_subparsers = db_parser.add_subparsers(dest="subcommand", title="subcommands")
    db_upgrade = db_subparsers.add_parser(
        "upgrade",
        help="Upgrade NeoZen's tables to this version (before your own migrations)",
    )
    db_upgrade.add_argument(
        "--database",
        help=(
            "Database URL (default: NEOZEN_DATABASE_URL, then [database] url "
            "in neozen.toml, else data/neozen.db). A password in it shows in "
            "the process list: prefer NEOZEN_DATABASE_URL_FILE"
        ),
    )
    db_upgrade.set_defaults(func=db.upgrade)
    db_purge = db_subparsers.add_parser(
        "purge",
        help="Delete the sessions, tokens and codes that expired a while ago",
    )
    db_purge.add_argument(
        "--older-than",
        default="7d",
        type=db.duration,
        help="How long ago they expired: 30m, 12h, 7d, 2w (default: 7d)",
    )
    db_purge.set_defaults(func=db.purge)


def _add_serve_command(subparsers: _Subparsers) -> None:
    """Serve command (production-mode unified Litestar app)."""
    serve_parser = subparsers.add_parser(
        "serve",
        help="Run the production server",
        description=(
            "Boot the unified Litestar app exposing the admin console "
            "and health endpoints. Configuration is read from environment "
            "variables (NEOZEN_*); CLI flags override env vars."
        ),
    )
    serve_parser.add_argument(
        "--host",
        help="Bind host (default: 0.0.0.0, env: NEOZEN_BIND_HOST)",
    )
    serve_parser.add_argument(
        "--port",
        type=int,
        help="Bind port (default: 8000, env: NEOZEN_BIND_PORT)",
    )
    serve_parser.add_argument(
        "--workers",
        type=int,
        help="Number of worker processes (default: 1, env: NEOZEN_WORKERS)",
    )
    serve_parser.add_argument(
        "--log-level",
        choices=["debug", "info", "warning", "error", "critical"],
        help="Log level (default: info, env: NEOZEN_LOG_LEVEL)",
    )
    serve_parser.add_argument(
        "--no-bootstrap",
        action="store_true",
        help="Skip first-run admin bootstrap (env: NEOZEN_BOOTSTRAP_ADMIN=false)",
    )
    serve_parser.set_defaults(func=serve_cmd.serve)


def main(args: list[str] | None = None) -> int:
    """Main CLI entry point."""
    parser = create_parser()
    parsed = parser.parse_args(args)

    if not parsed.command:
        parser.print_help()
        return 0

    # Handle commands with subcommands
    if parsed.command in (
        "subject",
        "client",
        "role",
        "token",
        "config",
        "data",
        "db",
    ) and not getattr(parsed, "subcommand", None):
        # The command's help, and a usage error: nothing was done.
        with contextlib.suppress(SystemExit):  # argparse exits after help
            parser.parse_args([parsed.command, "--help"])
        return 2

    # Execute the command function
    if hasattr(parsed, "func"):
        try:
            return parsed.func(parsed)
        except KeyboardInterrupt:
            print("\nOperation cancelled.")
            return 130
        except Exception as e:
            print(f"Error: {e}", file=sys.stderr)
            return 1

    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
