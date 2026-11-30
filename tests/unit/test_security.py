"""Password hashing and policy tests (`docs/09` §1.1, `docs/18` ADR-006)."""

from __future__ import annotations

import pytest
from app.core.security import (
    PASSWORD_MAX_LENGTH,
    PASSWORD_MIN_LENGTH,
    PasswordPolicyError,
    hash_password,
    password_needs_rehash,
    validate_password,
    verify_password,
)

PASSWORD = "correct horse battery staple"


def test_hash_uses_argon2id_and_verifies():
    digest = hash_password(PASSWORD)

    assert digest.startswith("$argon2id$")
    assert verify_password(digest, PASSWORD) is True
    assert verify_password(digest, "a different password") is False


def test_hashes_are_salted():
    assert hash_password(PASSWORD) != hash_password(PASSWORD)


def test_fresh_hash_does_not_need_rehash():
    assert password_needs_rehash(hash_password(PASSWORD)) is False


def test_unknown_hash_reports_needs_rehash():
    assert password_needs_rehash("not-a-valid-hash") is True


@pytest.mark.parametrize("password", ["", "short", "a" * (PASSWORD_MIN_LENGTH - 1)])
def test_passwords_below_minimum_are_rejected(password):
    with pytest.raises(PasswordPolicyError, match=f"{PASSWORD_MIN_LENGTH} characters"):
        validate_password(password)


def test_password_above_maximum_is_rejected():
    with pytest.raises(PasswordPolicyError, match=f"{PASSWORD_MAX_LENGTH} characters"):
        validate_password("a" * (PASSWORD_MAX_LENGTH + 1))


def test_boundary_lengths_are_accepted():
    validate_password("a" * PASSWORD_MIN_LENGTH)
    validate_password("a" * PASSWORD_MAX_LENGTH)


def test_hash_password_enforces_policy():
    with pytest.raises(PasswordPolicyError):
        hash_password("short")
