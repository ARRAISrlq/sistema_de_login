"""Regras de negócio do sistema de autenticação."""

from __future__ import annotations

import secrets

from .database import (
    User,
    UserRepository,
    parse_datetime,
    row_to_user,
    utc_now,
)
from .security import (
    InputValidator,
    SecretHasher,
    ValidationError,
    generate_recovery_code,
    normalize_recovery_code,
)


class AuthenticationError(ValueError):
    """Indica uma credencial que não pôde ser validada."""


class AccountLockedError(AuthenticationError):
    """Indica bloqueio temporário por excesso de tentativas."""


class AuthService:
    """Coordena autenticação e persistência sem depender do Flask."""

    def __init__(
        self,
        repository: UserRepository,
        *,
        max_login_attempts: int = 5,
        lockout_seconds: int = 60,
    ) -> None:
        self.repository = repository
        self.max_login_attempts = max_login_attempts
        self.lockout_seconds = lockout_seconds
        self._dummy_hash = SecretHasher.hash(secrets.token_urlsafe(24))

    def register(self, username: str, email: str, password: str) -> tuple[User, str]:
        clean_username = InputValidator.username(username)
        clean_email = InputValidator.email(email)
        valid_password = InputValidator.password(password)
        recovery_code = generate_recovery_code()
        user = self.repository.create(
            clean_username,
            clean_email,
            SecretHasher.hash(valid_password),
            SecretHasher.hash(normalize_recovery_code(recovery_code)),
        )
        return user, recovery_code

    def authenticate(self, identifier: str, password: str) -> User:
        clean_identifier = InputValidator.identifier(identifier)
        row = self.repository.find_by_identifier(clean_identifier)
        if row is None:
            SecretHasher.verify(password, self._dummy_hash)
            raise AuthenticationError("Usuário/e-mail ou senha inválidos.")

        locked_until = parse_datetime(row["locked_until"])
        if locked_until is not None and locked_until > utc_now():
            remaining = max(1, int((locked_until - utc_now()).total_seconds()) + 1)
            raise AccountLockedError(
                f"Conta temporariamente bloqueada. Tente novamente em {remaining} segundos."
            )

        if not SecretHasher.verify(password, row["password_hash"]):
            was_locked = self.repository.record_failed_login(
                int(row["id"]),
                int(row["failed_attempts"]),
                self.max_login_attempts,
                self.lockout_seconds,
            )
            if was_locked:
                raise AccountLockedError(
                    f"Muitas tentativas inválidas. A conta foi bloqueada por "
                    f"{self.lockout_seconds} segundos."
                )
            raise AuthenticationError("Usuário/e-mail ou senha inválidos.")

        last_login = self.repository.record_successful_login(int(row["id"]))
        return row_to_user(row, last_login_at=last_login)

    def recover_password(
        self,
        identifier: str,
        recovery_code: str,
        new_password: str,
    ) -> str:
        clean_identifier = InputValidator.identifier(identifier)
        valid_password = InputValidator.password(new_password)
        normalized_code = normalize_recovery_code(recovery_code)
        row = self.repository.find_by_identifier(clean_identifier)

        if row is None:
            SecretHasher.verify(normalized_code, self._dummy_hash)
            raise AuthenticationError("Usuário/e-mail ou código de recuperação inválidos.")
        if not normalized_code or not SecretHasher.verify(
            normalized_code, row["recovery_code_hash"]
        ):
            raise AuthenticationError("Usuário/e-mail ou código de recuperação inválidos.")
        if SecretHasher.verify(valid_password, row["password_hash"]):
            raise ValidationError("A nova senha deve ser diferente da senha atual.")

        new_recovery_code = generate_recovery_code()
        self.repository.update_password_and_recovery_code(
            int(row["id"]),
            SecretHasher.hash(valid_password),
            SecretHasher.hash(normalize_recovery_code(new_recovery_code)),
        )
        return new_recovery_code

    def change_password(
        self,
        user_id: int,
        current_password: str,
        new_password: str,
    ) -> None:
        row = self._require_user(user_id)
        if not SecretHasher.verify(current_password, row["password_hash"]):
            raise AuthenticationError("A senha atual está incorreta.")

        valid_password = InputValidator.password(new_password)
        if SecretHasher.verify(valid_password, row["password_hash"]):
            raise ValidationError("A nova senha deve ser diferente da senha atual.")
        self.repository.update_password(user_id, SecretHasher.hash(valid_password))

    def regenerate_recovery_code(self, user_id: int, password: str) -> str:
        row = self._require_user(user_id)
        if not SecretHasher.verify(password, row["password_hash"]):
            raise AuthenticationError("A senha está incorreta.")

        recovery_code = generate_recovery_code()
        self.repository.update_recovery_code(
            user_id,
            SecretHasher.hash(normalize_recovery_code(recovery_code)),
        )
        return recovery_code

    def get_user(self, user_id: int) -> User | None:
        row = self.repository.find_by_id(user_id)
        return row_to_user(row) if row is not None else None

    def _require_user(self, user_id: int):
        row = self.repository.find_by_id(user_id)
        if row is None:
            raise AuthenticationError("Usuário não encontrado.")
        return row
