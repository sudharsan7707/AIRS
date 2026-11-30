"""CLI account tests (`docs/04` §8, `docs/18` ADR-007)."""

from __future__ import annotations

from app.domain.enums import UserRole
from app.extensions import db
from app.models.user import User
from sqlalchemy import select

PASSWORD = "correct horse battery staple"


def _run(runner, args: list[str], username: str, password: str):
    return runner.invoke(args=args, input=f"{username}\n{password}\n{password}\n")


def _fetch(username: str) -> User | None:
    return db.session.execute(select(User).where(User.username == username)).scalar_one_or_none()


def test_create_admin_persists_hashed_admin(app):
    runner = app.test_cli_runner()

    result = _run(runner, ["create-admin"], "alice", PASSWORD)

    assert result.exit_code == 0, result.output
    user = _fetch("alice")
    assert user is not None
    assert user.role == UserRole.ADMIN
    assert user.is_active is True
    assert user.password_hash.startswith("$argon2id$")
    assert user.check_password(PASSWORD)
    assert PASSWORD not in result.output


def test_create_admin_refuses_second_admin_without_force(app):
    runner = app.test_cli_runner()
    assert _run(runner, ["create-admin"], "alice", PASSWORD).exit_code == 0

    result = _run(runner, ["create-admin"], "bob", PASSWORD)

    assert result.exit_code != 0
    assert "--force" in result.output
    assert _fetch("bob") is None


def test_create_admin_force_allows_another_admin(app):
    runner = app.test_cli_runner()
    assert _run(runner, ["create-admin"], "alice", PASSWORD).exit_code == 0

    result = _run(runner, ["create-admin", "--force"], "bob", PASSWORD)

    assert result.exit_code == 0, result.output
    assert _fetch("bob").role == UserRole.ADMIN


def test_create_admin_rejects_short_password(app):
    runner = app.test_cli_runner()

    result = runner.invoke(args=["create-admin"], input="carol\nshort\nshort\n")

    assert result.exit_code != 0
    assert "12 characters" in result.output
    assert _fetch("carol") is None


def test_create_admin_rejects_duplicate_username(app):
    runner = app.test_cli_runner()
    assert _run(runner, ["create-admin"], "alice", PASSWORD).exit_code == 0

    result = _run(runner, ["create-admin", "--force"], "alice", PASSWORD)

    assert result.exit_code != 0
    assert "already exists" in result.output


def test_create_user_honours_role(app):
    runner = app.test_cli_runner()

    result = _run(runner, ["create-user", "--role", "analyst"], "dave", PASSWORD)

    assert result.exit_code == 0, result.output
    assert _fetch("dave").role == UserRole.ANALYST


def test_create_user_defaults_to_viewer(app):
    runner = app.test_cli_runner()

    result = _run(runner, ["create-user"], "erin", PASSWORD)

    assert result.exit_code == 0, result.output
    assert _fetch("erin").role == UserRole.VIEWER
