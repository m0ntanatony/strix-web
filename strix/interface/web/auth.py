"""Password login and signed session cookies for the persistent web UI.

One operator password (``STRIX_WEB_PASSWORD``) guards the whole UI. A
successful login mints an HMAC-signed, expiring session cookie. The signing
key lives in the data directory (mode 0600), so sessions survive a restart of
the server, and rotating the key (deleting the file) logs everyone out.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import threading
import time
from typing import TYPE_CHECKING

from strix.utils.secret_files import write_secret_text


if TYPE_CHECKING:
    from pathlib import Path


SESSION_COOKIE = "strix_web_session"
SESSION_TTL_SECONDS = 7 * 24 * 3600

# Login throttling: after this many failures from one client within the
# window, further attempts are refused until the window passes.
_MAX_FAILURES = 5
_FAILURE_WINDOW_SECONDS = 15 * 60


def load_or_create_secret(path: Path) -> bytes:
    try:
        raw = path.read_text(encoding="utf-8").strip()
        if len(raw) >= 32:
            return raw.encode()
    except OSError:
        pass
    secret = secrets.token_urlsafe(48)
    write_secret_text(path, secret)
    return secret.encode()


def hash_password(password: str, *, salt: bytes | None = None, iterations: int = 390_000) -> str:
    """``pbkdf2_sha256$<iterations>$<salt>$<hash>``, for ``STRIX_WEB_PASSWORD_HASH``."""
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    salt_b64 = base64.urlsafe_b64encode(salt).decode()
    hash_b64 = base64.urlsafe_b64encode(digest).decode()
    return f"pbkdf2_sha256${iterations}${salt_b64}${hash_b64}"


def _verify_hash(password: str, encoded: str) -> bool:
    try:
        algorithm, iterations, salt_b64, hash_b64 = encoded.split("$")
        if algorithm != "pbkdf2_sha256":
            return False
        salt = base64.urlsafe_b64decode(salt_b64)
        expected = base64.urlsafe_b64decode(hash_b64)
        digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, int(iterations))
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(digest, expected)


class WebAuth:
    def __init__(
        self,
        *,
        secret: bytes,
        password: str | None = None,
        password_hash: str | None = None,
        username: str = "admin",
    ) -> None:
        if not password and not password_hash:
            raise ValueError("a password or password hash is required")
        self._secret = secret
        self._password = password
        self._password_hash = password_hash
        self.username = username
        self._failures: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    # -- credentials ---------------------------------------------------------

    def check_credentials(self, username: str, password: str) -> bool:
        user_ok = hmac.compare_digest(username.encode(), self.username.encode())
        if self._password_hash:
            pass_ok = _verify_hash(password, self._password_hash)
        else:
            pass_ok = hmac.compare_digest(password.encode(), (self._password or "").encode())
        return user_ok and pass_ok

    def throttled(self, client: str) -> bool:
        now = time.monotonic()
        with self._lock:
            recent = [
                t for t in self._failures.get(client, []) if now - t < _FAILURE_WINDOW_SECONDS
            ]
            self._failures[client] = recent
            return len(recent) >= _MAX_FAILURES

    def record_failure(self, client: str) -> None:
        with self._lock:
            self._failures.setdefault(client, []).append(time.monotonic())

    def clear_failures(self, client: str) -> None:
        with self._lock:
            self._failures.pop(client, None)

    # -- sessions ------------------------------------------------------------

    def _sign(self, payload: str) -> str:
        return hmac.new(self._secret, payload.encode(), hashlib.sha256).hexdigest()

    def mint_session(self, now: float | None = None) -> str:
        expires = int((now or time.time()) + SESSION_TTL_SECONDS)
        payload = f"{self.username}.{expires}.{secrets.token_hex(8)}"
        return f"{payload}.{self._sign(payload)}"

    def session_valid(self, cookie: str, now: float | None = None) -> bool:
        payload, sep, signature = cookie.rpartition(".")
        if not sep or not payload:
            return False
        if not hmac.compare_digest(self._sign(payload), signature):
            return False
        parts = payload.split(".")
        if len(parts) != 3:
            return False
        username, expires, _nonce = parts
        if username != self.username:
            return False
        try:
            return int(expires) > (now or time.time())
        except ValueError:
            return False


__all__ = [
    "SESSION_COOKIE",
    "SESSION_TTL_SECONDS",
    "WebAuth",
    "hash_password",
    "load_or_create_secret",
]
