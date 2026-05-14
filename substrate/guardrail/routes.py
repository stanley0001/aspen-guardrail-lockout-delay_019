"""Routes for guardrail auth flows."""
from __future__ import annotations

import secrets
from typing import Dict, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, status
from pydantic import BaseModel, Field

from guardrail.models import LOCKOUT_THRESHOLD, User, store

router = APIRouter()

_attempt_cache: Dict[str, int] = {}


class RegisterRequest(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=3, max_length=128)


class RegisterResponse(BaseModel):
    user_id: str
    username: str


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)


class LoginResponse(BaseModel):
    token: str
    username: str


class LogoutResponse(BaseModel):
    detail: str


class MeResponse(BaseModel):
    user_id: str
    username: str


class LockoutStatusResponse(BaseModel):
    username: str
    failed_count: int
    is_locked: bool


class DetailResponse(BaseModel):
    detail: str


class UnlockResponse(BaseModel):
    detail: str
    username: str


class StatusMessage(BaseModel):
    detail: str


def _clear_attempt_cache() -> None:
    _attempt_cache.clear()


def _get_token(authorization: Optional[str] = Header(default=None)) -> str:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Unauthorized")
    return authorization.split(" ", 1)[1]


def _get_required_user(username: str) -> User:
    user = store.get_user(username)
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    return user


def _attempt_count(username: str) -> int:
    return _attempt_cache.get(username, 0)


def _is_locked(user: User) -> bool:
    return user.is_locked or _attempt_count(user.username) >= LOCKOUT_THRESHOLD


def _increment_attempts(username: str) -> int:
    count = _attempt_count(username) + 1
    _attempt_cache[username] = count
    user = store.get_user(username)
    if user is not None:
        user.total_failed_attempts += 1
    return count


def _reset_attempts(username: str) -> None:
    _attempt_cache.pop(username, None)


def _issue_token() -> str:
    return secrets.token_hex(16)


@router.post("/auth/register", response_model=RegisterResponse)
def register(req: RegisterRequest) -> RegisterResponse:
    if store.get_user(req.username):
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Username taken")

    user = store.add_user(req.username, req.password)
    return RegisterResponse(user_id=user.user_id, username=user.username)


@router.post("/auth/login", response_model=LoginResponse)
def login(req: LoginRequest) -> LoginResponse:
    user = store.get_user(req.username)
    if user is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")

    if _is_locked(user):
        raise HTTPException(status_code=status.HTTP_423_LOCKED, detail="Account locked")

    if not store.check_password(req.username, req.password):
        _increment_attempts(req.username)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")

    _reset_attempts(req.username)
    token = _issue_token()
    store.add_session(token, req.username)
    return LoginResponse(token=token, username=req.username)


@router.post("/auth/logout", response_model=LogoutResponse)
def logout(token: str = Depends(_get_token)) -> LogoutResponse:
    username = store.get_session_user(token)
    if not username:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid session")

    store.remove_session(token)
    return LogoutResponse(detail="logged out")


@router.get("/auth/me", response_model=MeResponse)
def me(token: str = Depends(_get_token)) -> MeResponse:
    username = store.get_session_user(token)
    if not username:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid session")

    user = _get_required_user(username)
    return MeResponse(user_id=user.user_id, username=user.username)


@router.get("/auth/lockout-status/{username}", response_model=LockoutStatusResponse)
def lockout_status(username: str) -> LockoutStatusResponse:
    user = _get_required_user(username)
    return LockoutStatusResponse(
        username=username,
        failed_count=_attempt_count(username),
        is_locked=_is_locked(user),
    )


@router.post("/admin/reset-cache", response_model=StatusMessage)
def admin_reset_cache() -> StatusMessage:
    _clear_attempt_cache()
    return StatusMessage(detail="attempt cache cleared")


@router.post("/admin/unlock/{username}", response_model=UnlockResponse)
def admin_unlock(username: str) -> UnlockResponse:
    user = _get_required_user(username)
    user.is_locked = False
    user.total_failed_attempts = 0
    _reset_attempts(username)
    return UnlockResponse(detail="unlocked", username=username)
