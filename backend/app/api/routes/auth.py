from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from pydantic import BaseModel
import bcrypt

from app.database import get_db
from app.models.user import User
from app.models.role import RoleModel
from app.core.security import create_access_token

router = APIRouter()


class LoginRequest(BaseModel):
    email: str
    password: str


class LoginResponse(BaseModel):
    access_token: str
    token_type: str
    user: dict


@router.post("/auth/login", response_model=LoginResponse)
async def login(payload: LoginRequest, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(User).where(User.email == payload.email))
    user = result.scalar_one_or_none()

    if not user or not user.hashed_password:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Credenciales inválidas")

    if not bcrypt.checkpw(payload.password.encode(), user.hashed_password.encode()):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Credenciales inválidas")

    if not user.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Usuario inactivo")

    # Obtener nombre del rol
    role_name = "viewer"
    if user.role_id:
        role_result = await db.execute(select(RoleModel).where(RoleModel.id == user.role_id))
        role = role_result.scalar_one_or_none()
        if role:
            role_name = role.name

    token = create_access_token(data={
        "sub": str(user.id),
        "email": user.email,
        "role": role_name,
        "is_active": user.is_active,
    })

    return LoginResponse(
        access_token=token,
        token_type="bearer",
        user={"id": str(user.id), "email": user.email, "name": user.name, "role": role_name},
    )


@router.post("/auth/logout")
async def logout():
    # JWT es stateless — el cliente descarta el token
    return {"message": "Sesión cerrada"}


@router.get("/auth/me")
async def me(db: AsyncSession = Depends(get_db), credentials=Depends(__import__('app.api.deps', fromlist=['get_current_user']).get_current_user)):
    return credentials
