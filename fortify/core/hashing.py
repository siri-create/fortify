"""Compares salted SHA-256 (too fast for passwords) with bcrypt and Argon2id.

OWASP's first choice is Argon2id. It suggests bcrypt for older systems where
Argon2id is not available.
"""

import hashlib
import secrets
import time

import bcrypt
from argon2 import PasswordHasher, Type

BCRYPT_COST = 12               # OWASP sets 10 as the minimum
COMPARE_COSTS = (10, 11, 12)   # each step should take about twice as long
# One of the Argon2id settings OWASP recommends: 19 MiB of memory, 2 passes, 1 thread.
ARGON2_MEMORY_KIB = 19_456
ARGON2_PASSES = 2
ARGON2_THREADS = 1

SHA256_ROUNDS = 2_000          # one SHA-256 is too quick to time on its own


def sha256_salted(password: str, salt: bytes) -> str:
    return hashlib.sha256(salt + password.encode("utf-8")).hexdigest()


def time_sha256(password: str) -> float:
    """Average seconds for one salted SHA-256 hash."""
    salt = secrets.token_bytes(16)
    data = salt + password.encode("utf-8")
    start = time.perf_counter()
    for _ in range(SHA256_ROUNDS):
        hashlib.sha256(data).digest()
    return (time.perf_counter() - start) / SHA256_ROUNDS


def time_bcrypt(password: str, cost: int) -> tuple[float, str]:
    """Seconds for one bcrypt hash, and the hash itself."""
    salt = bcrypt.gensalt(rounds=cost)
    start = time.perf_counter()
    hashed = bcrypt.hashpw(password.encode("utf-8"), salt)
    return time.perf_counter() - start, hashed.decode("ascii")


def time_argon2(password: str) -> tuple[float, str]:
    """Seconds for one Argon2id hash, and the hash itself. The library adds the salt."""
    hasher = PasswordHasher(time_cost=ARGON2_PASSES, memory_cost=ARGON2_MEMORY_KIB,
                            parallelism=ARGON2_THREADS, type=Type.ID)
    start = time.perf_counter()
    hashed = hasher.hash(password)
    return time.perf_counter() - start, hashed


def compare(password: str) -> dict:
    """Hash the password all three ways. Nothing is saved."""
    salts = [secrets.token_bytes(16) for _ in range(2)]
    sha_seconds = time_sha256(password)

    bcrypt_times = []
    bcrypt_seconds, bcrypt_hash = 0.0, ""
    for cost in COMPARE_COSTS:
        seconds, hashed = time_bcrypt(password, cost)
        bcrypt_times.append({"cost": cost, "ms": round(seconds * 1000, 1)})
        if cost == BCRYPT_COST:
            bcrypt_seconds, bcrypt_hash = seconds, hashed

    argon2_seconds, argon2_hash = time_argon2(password)

    return {
        "sha256": {
            "ms": sha_seconds * 1000,
            "hashes_per_second": round(1 / sha_seconds),
            # The same password with two salts, to show that the results differ.
            "examples": [{"salt": s.hex(), "hash": sha256_salted(password, s)} for s in salts],
        },
        "bcrypt": {
            "cost": BCRYPT_COST,
            "ms": bcrypt_seconds * 1000,
            "hashes_per_second": round(1 / bcrypt_seconds, 1),
            "hash": bcrypt_hash,
            "by_cost": bcrypt_times,
        },
        "argon2": {
            "memory_mib": ARGON2_MEMORY_KIB // 1024,
            "passes": ARGON2_PASSES,
            "ms": argon2_seconds * 1000,
            "hashes_per_second": round(1 / argon2_seconds, 1),
            "hash": argon2_hash,
        },
        "times_slower": round(bcrypt_seconds / sha_seconds),
        "argon2_times_slower": round(argon2_seconds / sha_seconds),
    }
