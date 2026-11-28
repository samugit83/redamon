import hashlib
import time

import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer

from .config import settings

oauth2 = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/token")


def hash_password(password: str) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), b"fleet", 120_000).hex()


def issue_token(username: str, role: str) -> str:
    now = int(time.time())
    claims = {"sub": username, "role": role, "iat": now, "exp": now + settings.token_ttl_minutes * 60}
    return jwt.encode(claims, settings.jwt_secret, algorithm=settings.jwt_algorithm)


def current_claims(token: str = Depends(oauth2)) -> dict:
    try:
        return jwt.decode(token, settings.jwt_secret, algorithms=[settings.jwt_algorithm])
    except jwt.PyJWTError:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid token")


def require_role(role: str):
    def check(claims: dict = Depends(current_claims)) -> dict:
        if claims.get("role") != role:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "insufficient role")
        return claims
    return check
