"""Configurações da aplicação."""

from __future__ import annotations

import os
import secrets
from datetime import timedelta
from pathlib import Path

from flask import Flask


def configure_app(app: Flask) -> None:
    """Aplica configurações seguras para execução local ou na Vercel."""

    base_directory = Path(app.root_path).resolve().parent
    database = _database_config(base_directory)
    app.config.from_mapping(
        SECRET_KEY=_load_secret_key(Path(app.instance_path)),
        DATABASE=database,
        CSRF_ENABLED=True,
        MAX_LOGIN_ATTEMPTS=5,
        LOCKOUT_SECONDS=60,
        MAX_CONTENT_LENGTH=1_048_576,
        PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=(
            _environment_flag("SESSION_COOKIE_SECURE")
            or _environment_flag("VERCEL")
        ),
    )


def _database_config(base_directory: Path) -> str | Path:
    database_url = os.getenv("DATABASE_URL", "").strip()
    if database_url:
        if not database_url.startswith(("postgres://", "postgresql://")):
            raise RuntimeError("DATABASE_URL deve apontar para um banco PostgreSQL.")
        return database_url

    configured_database = os.getenv("LOGIN_DATABASE", "").strip()
    if configured_database:
        return Path(configured_database).expanduser().resolve()

    if _environment_flag("VERCEL"):
        raise RuntimeError(
            "DATABASE_URL não foi configurada. Conecte um PostgreSQL ao projeto."
        )

    return base_directory / "data" / "usuarios.db"


def _load_secret_key(instance_path: Path) -> str:
    environment_key = os.getenv("LOGIN_SECRET_KEY", "").strip()
    if environment_key:
        return environment_key

    if _environment_flag("VERCEL"):
        raise RuntimeError(
            "LOGIN_SECRET_KEY não foi configurada nas variáveis de ambiente."
        )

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
