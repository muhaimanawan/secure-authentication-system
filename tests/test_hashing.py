"""Tests for Scrypt password hashing, salting, verification, and token digests."""

from __future__ import annotations

import hashlib

from app.models.user_model import get_user_by_email
from app.security.hashing import (
    hash_password,
    hash_reset_token,
    inspect_scrypt_hash,
    is_scrypt_hash,
    verify_password,
)
from tests.conftest import register_user


def test_scrypt_hash_format_and_not_weak_algorithms():
    sample = "UnitTest!Pass#99"
    digest = hash_password(sample)

    assert is_scrypt_hash(digest)
    assert digest.startswith("scrypt:")
    assert sample not in digest
    assert digest != hashlib.md5(sample.encode()).hexdigest()
    assert digest != hashlib.sha1(sample.encode()).hexdigest()


def test_unique_salt_for_identical_passwords():
    sample = "SamePass!2026"
    hash_one = hash_password(sample)
    hash_two = hash_password(sample)

    assert hash_one != hash_two
    anatomy_one = inspect_scrypt_hash(hash_one)
    anatomy_two = inspect_scrypt_hash(hash_two)
    assert anatomy_one["salt"] != anatomy_two["salt"]
    assert anatomy_one["digest"] != anatomy_two["digest"]
    assert verify_password(hash_one, sample)
    assert verify_password(hash_two, sample)


def test_verify_password_rejects_wrong_input():
    digest = hash_password("Correct!Pass123")
    assert verify_password(digest, "Correct!Pass123") is True
    assert verify_password(digest, "Wrong!Pass123") is False
    assert verify_password(digest, "") is False


def test_database_stores_only_scrypt_hash(app, client):
    raw_password = "DbVerify!Pass#2026"
    register_user(client, password=raw_password)

    with app.app_context():
        user = get_user_by_email("ayesha@university.edu")
        assert user is not None
        assert is_scrypt_hash(user["password_hash"])
        assert raw_password not in user["password_hash"]
        assert verify_password(user["password_hash"], raw_password) is True


def test_reset_token_hashing_never_matches_plaintext():
    raw_token = "random-secret-token-value"
    hashed = hash_reset_token(raw_token)
    assert len(hashed) == 64
    assert raw_token not in hashed
