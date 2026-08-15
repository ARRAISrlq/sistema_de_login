"""Hash de segredos e validação das entradas."""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets


class ValidationError(ValueError):
    """Indica dados incompatíveis com as regras da aplicação."""


class SecretHasher:
    """Gera hashes PBKDF2 com salt aleatório e parâmetros persistidos."""

    ALGORITHM = "sha256"
    ITERATIONS = 600_000
    SALT_BYTES = 16

    @classmethod
    def hash(cls, secret: str) -> str:
        salt = secrets.token_bytes(cls.SALT_BYTES)
        digest = hashlib.pbkdf2_hmac(
            cls.ALGORITHM,
            secret.encode("utf-8"),
            salt,
            cls.ITERATIONS,
        )
        salt_text = base64.urlsafe_b64encode(salt).decode("ascii")
        digest_text = base64.urlsafe_b64encode(digest).decode("ascii")
        return f"pbkdf2_{cls.ALGORITHM}${cls.ITERATIONS}${salt_text}${digest_text}"

    @classmethod
    def verify(cls, secret: str, encoded_hash: str) -> bool:
        try:
            method, iterations_text, salt_text, expected_text = encoded_hash.split("$")
            if method != f"pbkdf2_{cls.ALGORITHM}":
                return False
            iterations = int(iterations_text)
            if iterations <= 0 or iterations > 10_000_000:
                return False

            salt = base64.urlsafe_b64decode(salt_text.encode("ascii"))
            expected = base64.urlsafe_b64decode(expected_text.encode("ascii"))
            calculated = hashlib.pbkdf2_hmac(
                cls.ALGORITHM,
                secret.encode("utf-8"),
                salt,
                iterations,
            )
            return hmac.compare_digest(calculated, expected)
        except (ValueError, TypeError, UnicodeError):
            return False


class InputValidator:
    """Normaliza e valida campos antes que cheguem ao banco."""

    USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_.-]{3,30}$")
    EMAIL_PATTERN = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")

    @classmethod
    def username(cls, value: str) -> str:
        username = value.strip()
        if not cls.USERNAME_PATTERN.fullmatch(username):
            raise ValidationError(
                "O usuário deve ter entre 3 e 30 caracteres e usar apenas letras, "
                "números, ponto, hífen ou sublinhado."
            )
        return username

    @classmethod
    def email(cls, value: str) -> str:
        email = value.strip().casefold()
        if len(email) > 254 or not cls.EMAIL_PATTERN.fullmatch(email):
            raise ValidationError("Informe um endereço de e-mail válido.")
        return email

    @staticmethod
    def password(value: str) -> str:
        problems: list[str] = []
        if len(value) < 8:
            problems.append("pelo menos 8 caracteres")
        if len(value) > 128:
            problems.append("no máximo 128 caracteres")
        if not any(character.islower() for character in value):
            problems.append("uma letra minúscula")
        if not any(character.isupper() for character in value):
            problems.append("uma letra maiúscula")
        if not any(character.isdigit() for character in value):
            problems.append("um número")
        if problems:
            raise ValidationError("A senha deve conter " + ", ".join(problems) + ".")
        return value

    @staticmethod
    def identifier(value: str) -> str:
        identifier = value.strip()
        if not identifier or len(identifier) > 254:
            raise ValidationError("Informe seu usuário ou e-mail.")
        return identifier


def generate_recovery_code() -> str:
    raw_code = secrets.token_hex(12).upper()
    return "-".join(raw_code[index : index + 4] for index in range(0, 24, 4))


def normalize_recovery_code(value: str) -> str:
    return re.sub(r"[\s-]+", "", value).upper()
