"""In-memory user store for guardrail."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Dict, Optional

LOCKOUT_THRESHOLD = 5


@dataclass
class User:
    user_id: str
    username: str
    password_hash: str
    is_locked: bool = False
    total_failed_attempts: int = 0


@dataclass
class Store:
    users: Dict[str, User] = field(default_factory=dict)
    sessions: Dict[str, str] = field(default_factory=dict)

    def reset(self) -> None:
        self.users.clear()
        self.sessions.clear()

    def get_user(self, username: str) -> Optional[User]:
        return self.users.get(username)

    def add_user(self, username: str, password: str) -> User:
        user_id = hashlib.sha256(username.encode()).hexdigest()[:12]
        user = User(
            user_id=user_id,
            username=username,
            password_hash=_hash(password),
        )
        self.users[username] = user
        return user

    def check_password(self, username: str, password: str) -> bool:
        user = self.users.get(username)
        if user is None:
            return False
        return user.password_hash == _hash(password)

    def add_session(self, token: str, username: str) -> None:
        self.sessions[token] = username

    def remove_session(self, token: str) -> None:
        self.sessions.pop(token, None)

    def get_session_user(self, token: str) -> Optional[str]:
        return self.sessions.get(token)


def _hash(password: str) -> str:
    return hashlib.sha256(password.encode()).hexdigest()


store = Store()


def seed(s: Store) -> None:
    s.add_user("alice", "alice123")
    s.add_user("bob", "bob123")
