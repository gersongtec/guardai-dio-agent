import hashlib
import hmac
import secrets
import sqlite3
from contextlib import closing

DB_PATH = "users.db"
PBKDF2_ITERATIONS = 600_000


def hash_password(password):
    """Create a salted password hash for registration or password changes."""
    if not isinstance(password, str) or not password:
        raise ValueError("password must be a non-empty string")

    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS
    )
    return "pbkdf2_sha256${}${}${}".format(
        PBKDF2_ITERATIONS, salt.hex(), digest.hex()
    )


def _verify_password(password, stored_hash):
    try:
        algorithm, iterations_text, salt_hex, digest_hex = stored_hash.split("$")
        iterations = int(iterations_text)
        if algorithm != "pbkdf2_sha256" or not 1 <= iterations <= 2_000_000:
            return False
        salt = bytes.fromhex(salt_hex)
        expected_digest = bytes.fromhex(digest_hex)
    except (AttributeError, TypeError, ValueError):
        return False

    actual_digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, iterations
    )
    return hmac.compare_digest(actual_digest, expected_digest)


def login(username, password):
    """Return the username on success, otherwise None.

    The users table must store password hashes in a `password_hash` column,
    never plaintext passwords. Make `username` UNIQUE in the schema.
    """
    if not isinstance(username, str) or not isinstance(password, str):
        return None

    with closing(sqlite3.connect(DB_PATH)) as conn:
        row = conn.execute(
            "SELECT username, password_hash FROM users WHERE username = ? LIMIT 1",
            (username,),
        ).fetchone()

    if row is None or not _verify_password(password, row[1]):
        return None
    return row[0]