"""Fábrica da aplicação Flask."""

from __future__ import annotations

import hmac
import secrets
from pathlib import Path

from flask import Flask, abort, render_template, request, session

from .config import configure_app
from .database import UserRepository
from .services import AuthService
from .web import web_blueprint


def create_app(test_config: dict[str, object] | None = None) -> Flask:
    """Cria e configura uma instância isolada da aplicação."""

    public_directory = Path(__file__).resolve().parent.parent / "public" / "assets"
    app = Flask(
        __name__,
        instance_relative_config=True,
        static_folder=str(public_directory),
        static_url_path="/assets",
    )
    configure_app(app)
    if test_config:
        app.config.update(test_config)

    repository = UserRepository(app.config["DATABASE"])
    app.extensions["auth_service"] = AuthService(
        repository,
        max_login_attempts=int(app.config["MAX_LOGIN_ATTEMPTS"]),
        lockout_seconds=int(app.config["LOCKOUT_SECONDS"]),
    )

    app.register_blueprint(web_blueprint)
    _register_csrf_protection(app)
    _register_security_headers(app)
    _register_error_pages(app)
    return app


def _register_csrf_protection(app: Flask) -> None:
    def csrf_token() -> str:
        token = session.get("_csrf_token")
        if not isinstance(token, str):
            token = secrets.token_urlsafe(32)
            session["_csrf_token"] = token
        return token

    app.jinja_env.globals["csrf_token"] = csrf_token

    @app.before_request
    def validate_csrf_token() -> None:
        if not app.config["CSRF_ENABLED"] or request.method not in {
            "POST",
            "PUT",
            "PATCH",
            "DELETE",
        }:
            return

        expected = session.get("_csrf_token")
        submitted = request.form.get("_csrf_token") or request.headers.get("X-CSRF-Token")
        if (
            not isinstance(expected, str)
            or not isinstance(submitted, str)
            or not hmac.compare_digest(expected, submitted)
        ):
            abort(400, description="A sessão do formulário expirou. Recarregue a página.")


def _register_security_headers(app: Flask) -> None:
    @app.after_request
    def add_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault(
            "Permissions-Policy", "camera=(), microphone=(), geolocation=()"
        )
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; img-src 'self' data:; style-src 'self'; "
            "script-src 'self'; font-src 'self'; form-action 'self'; "
            "base-uri 'self'; frame-ancestors 'none'",
        )
        if request.endpoint and request.endpoint.startswith("web."):
            response.headers.setdefault("Cache-Control", "no-store")
        return response


def _register_error_pages(app: Flask) -> None:
    @app.errorhandler(400)
    def bad_request(error):
        message = getattr(error, "description", "A requisição não pôde ser processada.")
        return render_template("error.html", code=400, message=message), 400

    @app.errorhandler(404)
    def not_found(_error):
        return render_template(
            "error.html", code=404, message="A página que você procura não existe."
        ), 404

    @app.errorhandler(500)
    def internal_error(_error):
        return render_template(
            "error.html", code=500, message="Ocorreu um erro inesperado. Tente novamente."
        ), 500
