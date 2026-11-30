"""Administrative CLI commands (`docs/04` §8, `docs/18` ADR-007/ADR-008).

Passwords are only ever read from a hidden interactive prompt: never from an
argument, never from an environment variable, and never echoed or logged.
No default account exists — the first administrator is created explicitly.
"""

from __future__ import annotations

import click
from flask import Flask, current_app
from flask.cli import with_appcontext
from sqlalchemy import func, select

from app.core.limits import MAX_USERNAME_LENGTH
from app.core.security import PasswordPolicyError, validate_password
from app.domain.enums import UserRole
from app.extensions import db
from app.models.user import User


def _prompt_username() -> str:
    username = click.prompt("Username").strip()
    if not username:
        raise click.ClickException("Username must not be empty.")
    if len(username) > MAX_USERNAME_LENGTH:
        raise click.ClickException(f"Username must be at most {MAX_USERNAME_LENGTH} characters.")
    return username


def _prompt_new_password() -> str:
    password = click.prompt("Password", hide_input=True, confirmation_prompt=True)
    try:
        validate_password(password)
    except PasswordPolicyError as exc:
        raise click.ClickException(str(exc)) from exc
    return password


def _active_admin_exists() -> bool:
    statement = (
        select(func.count())
        .select_from(User)
        .where(User.role == UserRole.ADMIN, User.is_active.is_(True))
    )
    return bool(db.session.execute(statement).scalar_one())


def _create_account(username: str, role: UserRole, password: str) -> User:
    existing = db.session.execute(
        select(User).where(User.username == username)
    ).scalar_one_or_none()
    if existing is not None:
        raise click.ClickException(f"A user named {username!r} already exists.")

    user = User(username=username, role=role, is_active=True)
    user.set_password(password)
    db.session.add(user)
    db.session.commit()
    return user


def _log_cli_action(action: str, username: str) -> None:
    """Record the command outcome in the log.

    A durable audit row needs the ``audit_logs`` table, which the Milestone 1
    baseline does not create (`docs/05` §4); the audit entry is added with the
    audit service in Milestone 5.
    """
    current_app.logger.info(
        "cli command completed",
        extra={"action": action, "outcome": "success", "cli_username": username},
    )


@click.command("create-admin")
@click.option(
    "--force",
    is_flag=True,
    help="Create another administrator even though an active one exists.",
)
@with_appcontext
def create_admin(force: bool) -> None:
    """Create the first administrator (prompts for a hidden, confirmed password)."""
    if not force and _active_admin_exists():
        raise click.ClickException(
            "An active administrator already exists. Use --force to create another."
        )
    username = _prompt_username()
    password = _prompt_new_password()
    user = _create_account(username, UserRole.ADMIN, password)
    _log_cli_action("cli.user_created", user.username)
    click.echo(f"Created administrator {user.username!r}.")


@click.command("create-user")
@click.option(
    "--role",
    type=click.Choice([role.value for role in UserRole], case_sensitive=False),
    default=UserRole.VIEWER.value,
    show_default=True,
    help="Role for the new account.",
)
@with_appcontext
def create_user(role: str) -> None:
    """Create an additional account with an explicit role."""
    username = _prompt_username()
    password = _prompt_new_password()
    user = _create_account(username, UserRole(role.lower()), password)
    _log_cli_action("cli.user_created", user.username)
    click.echo(f"Created {user.role.value} {user.username!r}.")


@click.group("retention")
def retention_group() -> None:
    """Retention maintenance (`docs/18` ADR-019)."""


@retention_group.command("sweep")
@with_appcontext
def retention_sweep() -> None:
    """Run one bounded retention sweep and record its audit entry."""
    from app.services import retention as retention_service

    result = retention_service.sweep()
    db.session.remove()
    click.echo("Retention sweep complete.")
    for table, count in sorted(result.deleted.items()):
        click.echo(f"  {table}: {count} deleted")


def register_cli(app: Flask) -> None:
    """Attach the administrative commands to ``app``."""
    app.cli.add_command(create_admin)
    app.cli.add_command(create_user)
    app.cli.add_command(retention_group)
