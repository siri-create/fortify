"""Settings. Secrets come from environment variables, never from this file."""

import os
import secrets


def _env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in {"1", "true", "yes"}


class Config:
    # Signs the session cookie, which carries the CSRF secret. If it is not set, a new
    # random key is made at each start, so an open page must be reloaded after a restart.
    SECRET_KEY = os.environ.get("FORTIFY_SECRET_KEY") or secrets.token_hex(32)

    DEBUG = _env_flag("FORTIFY_DEBUG")       # off unless you turn it on

    # Input limits. bcrypt reads at most 72 bytes, so nothing longer is accepted.
    MAX_PASSWORD_BYTES = 72
    MAX_CONTENT_LENGTH = 4 * 1024            # largest request body, in bytes

    # Only answer requests addressed to this computer (blocks DNS rebinding).
    TRUSTED_HOSTS = ["127.0.0.1", "localhost"]

    # Session cookie
    SESSION_COOKIE_NAME = "fortify_session"
    SESSION_COOKIE_HTTPONLY = True           # JavaScript cannot read it
    SESSION_COOKIE_SAMESITE = "Strict"       # other sites cannot cause it to be sent
    SESSION_COOKIE_SECURE = _env_flag("FORTIFY_HTTPS")   # turn on when using HTTPS

    WTF_CSRF_TIME_LIMIT = None               # token lasts as long as the session

    # Counts are kept in memory, which suits one process on one computer.
    RATELIMIT_STORAGE_URI = "memory://"
