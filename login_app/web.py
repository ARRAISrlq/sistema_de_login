"""Rotas HTTP e gerenciamento da sessão autenticada."""

from __future__ import annotations

from datetime import datetime
from functools import wraps
from typing import Any, Callable, TypeVar, cast

from flask import (
    Blueprint,
    current_app,
    flash,
    g,
    make_response,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from .database import DuplicateUserError, User, parse_datetime
from .security import ValidationError
from .services import AuthenticationError, AuthService


web_blueprint = Blueprint("web", __name__)
ViewFunction = TypeVar("ViewFunction", bound=Callable[..., Any])


def _auth() -> AuthService:
    return cast(AuthService, current_app.extensions["auth_service"])


@web_blueprint.before_app_request
def load_logged_user() -> None:
    user_id = session.get("user_id")
    g.user = _auth().get_user(int(user_id)) if isinstance(user_id, int) else None
    if user_id is not None and g.user is None:
        session.clear()


@web_blueprint.app_template_filter("datetime_br")
def format_datetime_br(value: str | None) -> str:
    parsed = parse_datetime(value)
    if parsed is None:
        return "Não disponível"
    local_time: datetime = parsed.astimezone()
    return local_time.strftime("%d/%m/%Y às %H:%M")


def login_required(view: ViewFunction) -> ViewFunction:
    @wraps(view)
    def wrapped_view(*args: Any, **kwargs: Any):
        if g.user is None:
            flash("Entre na sua conta para continuar.", "info")
            return redirect(url_for("web.login"), code=303)
        return view(*args, **kwargs)

    return cast(ViewFunction, wrapped_view)


@web_blueprint.get("/")
def index():
    if g.user is not None:
        return redirect(url_for("web.dashboard"), code=303)
    return render_template("index.html")


@web_blueprint.route("/entrar", methods=("GET", "POST"))
def login():
    if g.user is not None:
        return redirect(url_for("web.dashboard"), code=303)

    identifier = ""
    if request.method == "POST":
        identifier = request.form.get("identifier", "")
        password = request.form.get("password", "")
        try:
            user = _auth().authenticate(identifier, password)
        except (ValidationError, AuthenticationError) as error:
            flash(str(error), "error")
        else:
            session.clear()
            session["user_id"] = user.id
            session.permanent = True
            flash(f"Bem-vindo de volta, {user.username}.", "success")
            return redirect(url_for("web.dashboard"), code=303)

    return render_template("login.html", identifier=identifier)


@web_blueprint.route("/cadastro", methods=("GET", "POST"))
def register():
    if g.user is not None:
        return redirect(url_for("web.dashboard"), code=303)

    values = {
        "username": request.form.get("username", ""),
        "email": request.form.get("email", ""),
    }
    if request.method == "POST":
        password = request.form.get("password", "")
        confirmation = request.form.get("password_confirmation", "")
        if password != confirmation:
            flash("As senhas não coincidem.", "error")
        else:
            try:
                user, recovery_code = _auth().register(
                    values["username"], values["email"], password
                )
            except (ValidationError, DuplicateUserError) as error:
                flash(str(error), "error")
            else:
                response = make_response(
                    render_template(
                        "recovery_code.html",
                        page_title="Conta criada",
                        eyebrow="Cadastro concluído",
                        message=f"A conta de {user.username} está pronta.",
                        recovery_code=recovery_code,
                        action_label="Ir para o login",
                        action_url=url_for("web.login"),
                    ),
                    201,
                )
                response.headers["Cache-Control"] = "no-store"
                return response

    return render_template("register.html", values=values)


@web_blueprint.route("/recuperar-senha", methods=("GET", "POST"))
def recover_password():
    if g.user is not None:
        return redirect(url_for("web.dashboard"), code=303)

    identifier = request.form.get("identifier", "")
    if request.method == "POST":
        recovery_code = request.form.get("recovery_code", "")
        new_password = request.form.get("new_password", "")
        confirmation = request.form.get("password_confirmation", "")
        if new_password != confirmation:
            flash("As senhas não coincidem.", "error")
        else:
            try:
                new_recovery_code = _auth().recover_password(
                    identifier, recovery_code, new_password
                )
            except (ValidationError, AuthenticationError) as error:
                flash(str(error), "error")
            else:
                response = make_response(
                    render_template(
                        "recovery_code.html",
                        page_title="Senha redefinida",
                        eyebrow="Acesso recuperado",
                        message="Sua senha foi alterada e o código anterior foi invalidado.",
                        recovery_code=new_recovery_code,
                        action_label="Entrar com a nova senha",
                        action_url=url_for("web.login"),
                    )
                )
                response.headers["Cache-Control"] = "no-store"
                return response

    return render_template("recover_password.html", identifier=identifier)


@web_blueprint.get("/painel")
@login_required
def dashboard():
    return render_template("dashboard.html")


@web_blueprint.route("/alterar-senha", methods=("GET", "POST"))
@login_required
def change_password():
    if request.method == "POST":
        current_password = request.form.get("current_password", "")
        new_password = request.form.get("new_password", "")
        confirmation = request.form.get("password_confirmation", "")
        if new_password != confirmation:
            flash("As senhas não coincidem.", "error")
        else:
            try:
                _auth().change_password(g.user.id, current_password, new_password)
            except (ValidationError, AuthenticationError) as error:
                flash(str(error), "error")
            else:
                flash("Senha alterada com sucesso.", "success")
                return redirect(url_for("web.dashboard"), code=303)

    return render_template("change_password.html")


@web_blueprint.route("/novo-codigo", methods=("GET", "POST"))
@login_required
def new_recovery_code():
    if request.method == "POST":
        password = request.form.get("password", "")
        try:
            recovery_code = _auth().regenerate_recovery_code(g.user.id, password)
        except AuthenticationError as error:
            flash(str(error), "error")
        else:
            response = make_response(
                render_template(
                    "recovery_code.html",
                    page_title="Novo código",
                    eyebrow="Código renovado",
                    message="O código anterior não pode mais ser utilizado.",
                    recovery_code=recovery_code,
                    action_label="Voltar ao painel",
                    action_url=url_for("web.dashboard"),
                )
            )
            response.headers["Cache-Control"] = "no-store"
            return response

    return render_template("new_recovery_code.html")


@web_blueprint.post("/sair")
@login_required
def logout():
    session.clear()
    flash("Sua sessão foi encerrada com segurança.", "success")
    return redirect(url_for("web.login"), code=303)
