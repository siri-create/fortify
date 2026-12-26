import hashlib

import bcrypt
import pytest
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

from fortify.core import hashing


def test_sha256_matches_hashlib():
    assert hashing.sha256_salted("abc", b"salt") == hashlib.sha256(b"saltabc").hexdigest()


def test_same_password_with_two_salts_gives_two_hashes():
    first, second = hashing.compare("hunter2")["sha256"]["examples"]
    assert first["salt"] != second["salt"]
    assert first["hash"] != second["hash"]


def test_bcrypt_hash_verifies():
    result = hashing.compare("hunter2")["bcrypt"]
    assert result["hash"].startswith("$2b$12$")
    assert bcrypt.checkpw(b"hunter2", result["hash"].encode())
    assert not bcrypt.checkpw(b"wrong", result["hash"].encode())


def test_bcrypt_is_far_slower():
    assert hashing.compare("hunter2")["times_slower"] > 1000


def test_longest_allowed_password_works():
    assert hashing.time_bcrypt("é" * 36, 4)[1]       # exactly 72 bytes


def test_argon2id_uses_owasp_settings_and_verifies():
    hashed = hashing.compare("hunter2")["argon2"]["hash"]
    assert hashed.startswith("$argon2id$v=19$m=19456,t=2,p=1$")
    assert PasswordHasher().verify(hashed, "hunter2")
    with pytest.raises(VerifyMismatchError):
        PasswordHasher().verify(hashed, "wrong")
