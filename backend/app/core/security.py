import secrets
import re
from datetime import datetime, timedelta, timezone
from typing import Optional, Any
from jose import JWTError, jwt
from passlib.context import CryptContext
from app.config import settings

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

def hash_password(password: str) -> str:
    return pwd_context.hash(password)

def verify_password(plain_password: str, hashed_password: str) -> bool:
    return pwd_context.verify(plain_password, hashed_password)

def create_access_token(data: dict, expires_delta: Optional[timedelta] = None) -> str:
    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + (expires_delta or timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES))
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, settings.SECRET_KEY, algorithm="HS256")

def verify_token(token: str) -> dict:
    try:
        payload = jwt.decode(token, settings.SECRET_KEY, algorithms=["HS256"])
        return payload
    except JWTError:
        return {}

def generate_api_key() -> str:
    return secrets.token_urlsafe(32)

def mask_secret(value: str) -> str:
    """Enmascara un secreto: primeros 3 chars + **** + últimos 4 chars.
    Secretos < 8 chars retornan solo '****'."""
    if not value or len(value) < 8:
        return "****"
    return value[:3] + "****" + value[-4:]

# Patrones comunes de secretos para limpieza automática
_SECRET_PATTERNS = [
    (r'(sk-[a-zA-Z0-9]{20,})', lambda m: mask_secret(m.group(1))),
    (r'(ghp_[a-zA-Z0-9]{36})', lambda m: mask_secret(m.group(1))),
    (r'(gho_[a-zA-Z0-9]{36})', lambda m: mask_secret(m.group(1))),
    (r'(AKIA[0-9A-Z]{16})', lambda m: mask_secret(m.group(1))),
    (r'(-----BEGIN (?:RSA |EC )?PRIVATE KEY-----[sS]+?-----END (?:RSA |EC )?PRIVATE KEY-----)', lambda m: "[PRIVATE KEY REDACTED]"),
]

def sanitize_text_for_output(text: str) -> str:
    """Enmascara patrones de secretos conocidos en cualquier texto."""
    for pattern, replacer in _SECRET_PATTERNS:
        text = re.sub(pattern, replacer, text)
    return text
