"""Camada de persistência compatível com SQLite e PostgreSQL."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any


@dataclass(frozen=True, slots=True)
class User:
    """Dados públicos de um usuário autenticado."""

    id: int
    username: str
    email: str
    created_at: str
    last_login_at: str | None


class DuplicateUserError(ValueError):
    """Indica conflito de nome de usuário ou e-mail."""


DatabaseRow = sqlite3.Row | dict[str, Any]


class UserRepository:
    """Executa todas as operações relacionadas a usuários."""

    def __init__(self, database: str | Path) -> None:
        database_text = str(database)
        self.is_postgres = database_text.startswith(("postgres://", "postgresql://"))
        self.database_url = database_text if self.is_postgres else None
        self.database_path = None if self.is_postgres else Path(database)
        self._initialize_database()

    @contextmanager
    def _connection(self) -> Iterator[Any]:
        if self.is_postgres:
            try:
                import psycopg
                from psycopg.rows import dict_row
            except ImportError as error:
                raise RuntimeError(
                    "O driver psycopg é necessário para usar PostgreSQL."
                ) from error

            with psycopg.connect(
                self.database_url,
                connect_timeout=10,
                row_factory=dict_row,
            ) as connection:
                yield connection
            return

        if self.database_path is None:
            raise RuntimeError("O caminho do banco SQLite não foi configurado.")

        connection = sqlite3.connect(self.database_path, timeout=5)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 5000")
        try:
            with connection:
                yield connection
        finally:
            connection.close()

    def _initialize_database(self) -> None:
        if self.database_path is not None:
            self.database_path.parent.mkdir(parents=True, exist_ok=True)

        id_definition = "BIGSERIAL PRIMARY KEY"
        if not self.is_postgres:
            id_definition = "INTEGER PRIMARY KEY AUTOINCREMENT"
        with self._connection() as connection:
            connection.execute(
                f"""
                CREATE TABLE IF NOT EXISTS users (
                    id {id_definition},
                    username TEXT NOT NULL,
                    email TEXT NOT NULL,
                    password_hash TEXT NOT NULL,
                    recovery_code_hash TEXT NOT NULL,
                    failed_attempts INTEGER NOT NULL DEFAULT 0,
                    locked_until TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    last_login_at TEXT
                )
                """
            )
            if self.is_postgres:
                connection.execute(
                    """
                    CREATE UNIQUE INDEX IF NOT EXISTS users_username_ci_unique
                    ON users (LOWER(username))
                    """
                )
                connection.execute(
                    """
                    CREATE UNIQUE INDEX IF NOT EXISTS users_email_ci_unique
                    ON users (LOWER(email))
                    """
                )
            else:
                connection.execute(
                    """
                    CREATE UNIQUE INDEX IF NOT EXISTS users_username_ci_unique
                    ON users (username COLLATE NOCASE)
                    """
                )
                connection.execute(
                    """
                    CREATE UNIQUE INDEX IF NOT EXISTS users_email_ci_unique
                    ON users (email COLLATE NOCASE)
                    """
                )

    def create(
        self,
        username: str,
        email: str,
        password_hash: str,
        recovery_code_hash: str,
    ) -> User:
        timestamp = utc_now().isoformat()
        if self.is_postgres:
            return self._create_postgres(
                username, email, password_hash, recovery_code_hash, timestamp
            )

        try:
            with self._connection() as connection:
                cursor = connection.execute(
                    """
                    INSERT INTO users (
                        username, email, password_hash, recovery_code_hash,
                        created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        username,
                        email,
                        password_hash,
                        recovery_code_hash,
                        timestamp,
                        timestamp,
                    ),
                )
                user_id = int(cursor.lastrowid)
        except sqlite3.IntegrityError as error:
            message = str(error).casefold()
            if "username" in message:
                raise DuplicateUserError("Esse nome de usuário já está em uso.") from error
            if "email" in message:
                raise DuplicateUserError("Esse e-mail já está cadastrado.") from error
            raise DuplicateUserError("Não foi possível cadastrar essa conta.") from error

        return User(user_id, username, email, timestamp, None)

    def _create_postgres(
        self,
        username: str,
        email: str,
        password_hash: str,
        recovery_code_hash: str,
        timestamp: str,
    ) -> User:
        try:
            import psycopg
        except ImportError as error:
            raise RuntimeError(
                "O driver psycopg é necessário para usar PostgreSQL."
            ) from error

        try:
            with self._connection() as connection:
                cursor = connection.execute(
                    """
                    INSERT INTO users (
                        username, email, password_hash, recovery_code_hash,
                        created_at, updated_at
                    ) VALUES (%s, %s, %s, %s, %s, %s)
                    RETURNING id
                    """,
                    (
                        username,
                        email,
                        password_hash,
                        recovery_code_hash,
                        timestamp,
                        timestamp,
                    ),
                )
                row = cursor.fetchone()
                if row is None:
                    raise RuntimeError("O PostgreSQL não retornou o usuário criado.")
                user_id = int(row["id"])
        except psycopg.errors.UniqueViolation as error:
            constraint = (error.diag.constraint_name or "").casefold()
            if "username" in constraint:
                raise DuplicateUserError("Esse nome de usuário já está em uso.") from error
            if "email" in constraint:
                raise DuplicateUserError("Esse e-mail já está cadastrado.") from error
            raise DuplicateUserError("Não foi possível cadastrar essa conta.") from error

        return User(user_id, username, email, timestamp, None)

    def find_by_identifier(self, identifier: str) -> DatabaseRow | None:
        with self._connection() as connection:
            if self.is_postgres:
                return connection.execute(
                    """
                    SELECT * FROM users
                    WHERE LOWER(username) = LOWER(%s) OR LOWER(email) = LOWER(%s)
                    LIMIT 1
                    """,
                    (identifier, identifier),
                ).fetchone()

            return connection.execute(
                """
                SELECT * FROM users
                WHERE username = ? COLLATE NOCASE OR email = ? COLLATE NOCASE
                LIMIT 1
                """,
                (identifier, identifier),
            ).fetchone()

    def find_by_id(self, user_id: int) -> DatabaseRow | None:
        with self._connection() as connection:
            return connection.execute(
                self._query("SELECT * FROM users WHERE id = ?"),
                (user_id,),
            ).fetchone()

    def record_failed_login(
        self,
        user_id: int,
        current_attempts: int,
        max_attempts: int,
        lockout_seconds: int,
    ) -> bool:
        attempts = current_attempts + 1
        should_lock = attempts >= max_attempts
        locked_until = None
        if should_lock:
            locked_until = (utc_now() + timedelta(seconds=lockout_seconds)).isoformat()
            attempts = 0

        with self._connection() as connection:
            connection.execute(
                self._query(
                    """
                    UPDATE users
                    SET failed_attempts = ?, locked_until = ?, updated_at = ?
                    WHERE id = ?
                    """
                ),
                (attempts, locked_until, utc_now().isoformat(), user_id),
            )
        return should_lock

    def record_successful_login(self, user_id: int) -> str:
        timestamp = utc_now().isoformat()
        with self._connection() as connection:
            connection.execute(
                self._query(
                    """
                    UPDATE users
                    SET failed_attempts = 0, locked_until = NULL,
                        last_login_at = ?, updated_at = ?
                    WHERE id = ?
                    """
                ),
                (timestamp, timestamp, user_id),
            )
        return timestamp

    def update_password(self, user_id: int, password_hash: str) -> None:
        with self._connection() as connection:
            connection.execute(
                self._query(
                    """
                    UPDATE users
                    SET password_hash = ?, failed_attempts = 0,
                        locked_until = NULL, updated_at = ?
                    WHERE id = ?
                    """
                ),
                (password_hash, utc_now().isoformat(), user_id),
            )

    def update_password_and_recovery_code(
        self,
        user_id: int,
        password_hash: str,
        recovery_code_hash: str,
    ) -> None:
        with self._connection() as connection:
            connection.execute(
                self._query(
                    """
                    UPDATE users
                    SET password_hash = ?, recovery_code_hash = ?,
                        failed_attempts = 0, locked_until = NULL, updated_at = ?
                    WHERE id = ?
                    """
                ),
                (password_hash, recovery_code_hash, utc_now().isoformat(), user_id),
            )

    def update_recovery_code(self, user_id: int, recovery_code_hash: str) -> None:
        with self._connection() as connection:
            connection.execute(
                self._query(
                    """
                    UPDATE users
                    SET recovery_code_hash = ?, updated_at = ?
                    WHERE id = ?
                    """
                ),
                (recovery_code_hash, utc_now().isoformat(), user_id),
            )

    def _query(self, statement: str) -> str:
        return statement.replace("?", "%s") if self.is_postgres else statement


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def parse_datetime(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value)
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def row_to_user(row: DatabaseRow, last_login_at: str | None = None) -> User:
    return User(
        id=int(row["id"]),
        username=str(row["username"]),
        email=str(row["email"]),
        created_at=str(row["created_at"]),
        last_login_at=last_login_at or row["last_login_at"],
    )
