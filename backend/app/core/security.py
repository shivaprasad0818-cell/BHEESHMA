"""Password hashing, tokens, TOTP and field encryption."""
from __future__ import annotations

import hashlib
import re
import secrets
import uuid
from datetime import datetime, timedelta, timezone

import jwt
import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from cryptography.fernet import Fernet

from app.core.config import get_settings

ISSUER = "bheeshma"
_ph = PasswordHasher()  # Argon2id with library defaults


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def as_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


# ---- passwords ---------------------------------------------------------------
def hash_password(password: str) -> str:
    return _ph.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    try:
        return _ph.verify(password_hash, password)
    except (VerificationError, InvalidHashError):
        return False


def needs_rehash(password_hash: str) -> bool:
    return _ph.check_needs_rehash(password_hash)


def password_fingerprint(password_hash: str) -> str:
    """Changes whenever the password changes; binds reset tokens to one use."""
    return hashlib.sha256(password_hash.encode()).hexdigest()[:16]


def validate_password_policy(password: str, email: str = "", min_length: int = 12) -> list[str]:
    problems = []
    if len(password) < max(12, min_length):
        problems.append(f"must be at least {max(12, min_length)} characters")
    if len(password) > 128:
        problems.append("must be at most 128 characters")
    classes = sum(bool(re.search(p, password)) for p in (r"[a-z]", r"[A-Z]", r"\d", r"[^\w\s]"))
    if classes < 3:
        problems.append("must mix at least three of: lowercase, uppercase, digits, symbols")
    local = email.split("@")[0].lower()
    if local and len(local) >= 4 and local in password.lower():
        problems.append("must not contain your email name")
    return problems


# ---- tokens ------------------------------------------------------------------
def hash_token(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


def new_refresh_token() -> str:
    return secrets.token_urlsafe(48)


def _encode(claims: dict, ttl: timedelta) -> str:
    now = utcnow()
    payload = {"iss": ISSUER, "iat": now, "exp": now + ttl, "jti": uuid.uuid4().hex, **claims}
    return jwt.encode(payload, get_settings().jwt_secret, algorithm="HS256")


def create_access_token(user_id: uuid.UUID, org_id: uuid.UUID | None, session_id: uuid.UUID) -> str:
    return _encode(
        {"typ": "access", "sub": str(user_id), "org": str(org_id) if org_id else None, "sid": str(session_id)},
        timedelta(minutes=get_settings().access_ttl_minutes),
    )


def create_purpose_token(purpose: str, user_id: uuid.UUID, ttl_minutes: int, extra: dict | None = None) -> str:
    return _encode({"typ": purpose, "sub": str(user_id), **(extra or {})}, timedelta(minutes=ttl_minutes))


def decode_token(token: str, expected_type: str) -> dict:
    claims = jwt.decode(
        token, get_settings().jwt_secret, algorithms=["HS256"], issuer=ISSUER,
        options={"require": ["exp", "iat", "sub", "typ", "iss"]},
    )
    if claims.get("typ") != expected_type:
        raise jwt.InvalidTokenError("wrong token type")
    return claims


# ---- MFA and field encryption ------------------------------------------------
def _fernet() -> Fernet:
    return Fernet(get_settings().field_encryption_key.encode())


def encrypt_secret(plain: str) -> str:
    return _fernet().encrypt(plain.encode()).decode()


def decrypt_secret(token: str) -> str:
    return _fernet().decrypt(token.encode()).decode()


def generate_totp_secret() -> str:
    return pyotp.random_base32()


def totp_uri(secret: str, email: str) -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=email, issuer_name="BHEESHMA")


def verify_totp(secret: str, code: str) -> bool:
    return bool(code) and pyotp.TOTP(secret).verify(code.strip(), valid_window=1)


DUMMY_HASH = hash_password("timing-equaliser-not-a-real-password")
