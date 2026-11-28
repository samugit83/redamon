from fastapi import APIRouter, Depends, HTTPException
from fastapi.security import OAuth2PasswordRequestForm

from ..core.security import hash_password, issue_token
from ..store import USERS

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])


@router.post("/token")
def token(form: OAuth2PasswordRequestForm = Depends()):
    user = USERS.get(form.username)
    if not user or user["password"] != hash_password(form.password):
        raise HTTPException(401, "invalid credentials")
    return {"access_token": issue_token(form.username, user["role"]), "token_type": "bearer"}
