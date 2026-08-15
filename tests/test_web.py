"""Testes de integração dos fluxos HTTP."""

from __future__ import annotations

import re
import tempfile
import unittest
from pathlib import Path

from login_app import create_app
from login_app.security import SecretHasher


class WebAuthenticationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.original_iterations = SecretHasher.ITERATIONS
        SecretHasher.ITERATIONS = 10_000

    @classmethod
    def tearDownClass(cls) -> None:
        SecretHasher.ITERATIONS = cls.original_iterations

    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.database_path = Path(self.temporary_directory.name) / "test_users.db"
        self.app = create_app(
            {
                "TESTING": True,
                "SECRET_KEY": "test-secret-key",
                "DATABASE": self.database_path,
                "MAX_LOGIN_ATTEMPTS": 5,
                "LOCKOUT_SECONDS": 60,
            }
        )
        self.client = self.app.test_client()

    def tearDown(self) -> None:
        self.temporary_directory.cleanup()

    def csrf(self, path: str) -> str:
        response = self.client.get(path)
        match = re.search(rb'name="_csrf_token" value="([^"]+)"', response.data)
        self.assertIsNotNone(match)
        return match.group(1).decode("utf-8")

    def register(self) -> str:
        response = self.client.post(
            "/cadastro",
            data={
                "_csrf_token": self.csrf("/cadastro"),
                "username": "alice",
                "email": "alice@example.com",
                "password": "SenhaForte1",
                "password_confirmation": "SenhaForte1",
            },
        )
        self.assertEqual(201, response.status_code)
        match = re.search(rb'data-recovery-code="([^"]+)"', response.data)
        self.assertIsNotNone(match)
        return match.group(1).decode("utf-8")

    def login(self, password: str = "SenhaForte1"):
        return self.client.post(
            "/entrar",
            data={
                "_csrf_token": self.csrf("/entrar"),
                "identifier": "alice",
                "password": password,
            },
        )

    def test_public_pages_and_security_headers(self) -> None:
        response = self.client.get("/")

        self.assertEqual(200, response.status_code)
        self.assertIn(b"Guardiao", response.data.replace(b"\xc3\xa3", b"a"))
        self.assertEqual("DENY", response.headers["X-Frame-Options"])
        self.assertIn("default-src 'self'", response.headers["Content-Security-Policy"])
        static_response = self.client.get("/assets/styles.css")
        self.assertEqual(200, static_response.status_code)
        static_response.close()

    def test_username_and_email_are_unique_ignoring_case(self) -> None:
        self.register()

        duplicate_username = self.client.post(
            "/cadastro",
            data={
                "_csrf_token": self.csrf("/cadastro"),
                "username": "ALICE",
                "email": "outra@example.com",
                "password": "SenhaForte1",
                "password_confirmation": "SenhaForte1",
            },
        )
        self.assertIn("nome de usuário já está em uso".encode(), duplicate_username.data)

        duplicate_email = self.client.post(
            "/cadastro",
            data={
                "_csrf_token": self.csrf("/cadastro"),
                "username": "outra-pessoa",
                "email": "ALICE@EXAMPLE.COM",
                "password": "SenhaForte1",
                "password_confirmation": "SenhaForte1",
            },
        )
        self.assertIn("e-mail já está cadastrado".encode(), duplicate_email.data)

    def test_registration_login_dashboard_and_logout(self) -> None:
        self.register()
        login_response = self.login()

        self.assertEqual(303, login_response.status_code)
        dashboard = self.client.get("/painel")
        self.assertEqual(200, dashboard.status_code)
        self.assertIn(b"alice@example.com", dashboard.data)

        logout = self.client.post(
            "/sair", data={"_csrf_token": self.csrf("/painel")}
        )
        self.assertEqual(303, logout.status_code)
        self.assertEqual(303, self.client.get("/painel").status_code)

    def test_password_and_code_are_hashed_in_database(self) -> None:
        recovery_code = self.register()
        service = self.app.extensions["auth_service"]
        row = service.repository.find_by_identifier("alice")

        self.assertIsNotNone(row)
        self.assertNotIn("SenhaForte1", row["password_hash"])
        self.assertNotIn(recovery_code.replace("-", ""), row["recovery_code_hash"])
        self.assertTrue(row["password_hash"].startswith("pbkdf2_sha256$"))

    def test_recovery_rotates_code_and_changes_password(self) -> None:
        recovery_code = self.register()
        response = self.client.post(
            "/recuperar-senha",
            data={
                "_csrf_token": self.csrf("/recuperar-senha"),
                "identifier": "alice",
                "recovery_code": recovery_code,
                "new_password": "NovaSenha2",
                "password_confirmation": "NovaSenha2",
            },
        )

        self.assertEqual(200, response.status_code)
        self.assertNotIn(recovery_code.encode(), response.data)
        self.assertEqual(303, self.login("NovaSenha2").status_code)

    def test_change_password_requires_authenticated_session(self) -> None:
        self.register()
        self.assertEqual(303, self.client.get("/alterar-senha").status_code)
        self.login()

        response = self.client.post(
            "/alterar-senha",
            data={
                "_csrf_token": self.csrf("/alterar-senha"),
                "current_password": "SenhaForte1",
                "new_password": "OutraSenha3",
                "password_confirmation": "OutraSenha3",
            },
        )
        self.assertEqual(303, response.status_code)

    def test_csrf_is_required_on_post_requests(self) -> None:
        response = self.client.post(
            "/entrar", data={"identifier": "alice", "password": "SenhaForte1"}
        )

        self.assertEqual(400, response.status_code)
        self.assertIn("sessão do formulário expirou".encode(), response.data)

    def test_repeated_invalid_logins_lock_account(self) -> None:
        self.register()
        for _ in range(4):
            response = self.login("SenhaErrada1")
            self.assertEqual(200, response.status_code)

        response = self.login("SenhaErrada1")
        self.assertIn("bloqueada por 60 segundos".encode(), response.data)
        response = self.login("SenhaForte1")
        self.assertIn("temporariamente bloqueada".encode(), response.data)


if __name__ == "__main__":
    unittest.main()
