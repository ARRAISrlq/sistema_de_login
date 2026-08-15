"""Configurações da aplicação."""

from __future__ import annotations

import os
import secrets
from datetime import timedelta
from pathlib import Path

from flask import Flask


def configure_app(app: Flask) -> None:
    """Aplica configurações seguras com valores adequados ao uso local."""

    base_directory = Path(app.root_path).resolve().parent
    configured_database = os.getenv("LOGIN_DATABASE", "").strip()
    database_path = (
        Path(configured_database).expanduser().resolve()
        if configured_database
        else base_directory / "data" / "usuarios.db"
    )
    app.config.from_mapping(
        SECRET_KEY=_load_secret_key(Path(app.instance_path)),
        DATABASE=database_path,
        CSRF_ENABLED=True,
        MAX_LOGIN_ATTEMPTS=5,
        LOCKOUT_SECONDS=60,
        MAX_CONTENT_LENGTH=1_048_576,
        PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=_environment_flag("SESSION_COOKIE_SECURE"),
    )


def _load_secret_key(instance_path: Path) -> str:
    environment_key = os.getenv("LOGIN_SECRET_KEY", "").strip()
    if environment_key:
        return environment_key

    instance_path.mkdir(parents=True, exist_ok=True)
    key_path = instance_path / "secret_key"
    if key_path.exists():
        key = key_path.read_text(encoding="utf-8").strip()
        if key:
            return key

    key = secrets.token_urlsafe(48)
    key_path.write_text(key, encoding="utf-8")
    try:
        key_path.chmod(0o600)
    except OSError:
        pass
    return key


def _environment_flag(name: str) -> bool:
    return os.getenv(name, "").strip().casefold() in {"1", "true", "yes", "on"}
