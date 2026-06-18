import sys
if sys.platform == "win32":
    try: sys.stdout.reconfigure(encoding="utf-8")
    except: pass

import os
import hashlib
import secrets
import uuid as _uuid
from datetime import datetime, timedelta, timezone

try:
    import bcrypt
except ImportError:
    bcrypt = None

try:
    import jwt as PyJWT
except ImportError:
    PyJWT = None

from heaudit.db import ComplianceDB

_JWT_SECRET = None


def _get_jwt_secret() -> str:
    global _JWT_SECRET
    if _JWT_SECRET:
        return _JWT_SECRET
    try:
        sys.path.insert(0, "D:/shared-skills-tools")
        from api_key_loader import get_key
        secret = get_key("HEAUDIT_JWT_SECRET")
        if secret:
            _JWT_SECRET = secret
            return _JWT_SECRET
    except Exception:
        pass
    _JWT_SECRET = secrets.token_hex(32)
    return _JWT_SECRET


def hash_password(password: str) -> str:
    if bcrypt is None:
        raise ImportError("请安装 bcrypt: pip install bcrypt")
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=12)).decode("utf-8")


def verify_password(password: str, password_hash: str) -> bool:
    if bcrypt is None:
        raise ImportError("请安装 bcrypt: pip install bcrypt")
    try:
        return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("utf-8"))
    except Exception:
        return False


def create_token(user_id: str, email: str, role: str) -> str:
    if PyJWT is None:
        raise ImportError("请安装 PyJWT: pip install PyJWT")
    now = datetime.now(timezone.utc)
    payload = {
        "sub": user_id,
        "email": email,
        "role": role,
        "iat": now,
        "exp": now + timedelta(days=7),
    }
    return PyJWT.encode(payload, _get_jwt_secret(), algorithm="HS256")


def decode_token(token: str) -> dict:
    if PyJWT is None:
        raise ImportError("请安装 PyJWT: pip install PyJWT")
    return PyJWT.decode(token, _get_jwt_secret(), algorithms=["HS256"])


def generate_api_key() -> tuple:
    full_key = "hk_" + secrets.token_hex(16)
    key_hash = hashlib.sha256(full_key.encode()).hexdigest()
    key_prefix = full_key[:10]
    return full_key, key_hash, key_prefix


def hash_api_key(full_key: str) -> str:
    return hashlib.sha256(full_key.encode()).hexdigest()


def verify_api_key(full_key: str, key_hash: str) -> bool:
    return hashlib.sha256(full_key.encode()).hexdigest() == key_hash
