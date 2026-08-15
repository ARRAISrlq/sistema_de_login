"""Ponto de entrada da aplicação web de autenticação."""

from __future__ import annotations

import os

from login_app import create_app


app = create_app()


if __name__ == "__main__":
    port = int(os.getenv("PORT", "5000"))
    debug = os.getenv("FLASK_DEBUG", "").strip().casefold() in {"1", "true", "yes"}
    app.run(host="127.0.0.1", port=port, debug=debug)
