"""Webmail Flask simplifié, sécurisé par défaut."""

import os

from flask import Flask, render_template, request
from flask_wtf.csrf import CSRFError

from . import auth, db, health, mail, observability, security
from .config import Config
from .extensions import csrf, limiter

_WEAK_SECRETS = {"", "change-me", "changeme", "secret", "dev"}


def create_app(test_config: dict | None = None) -> Flask:
    app = Flask(__name__, instance_relative_config=True)
    app.config.from_object(Config)
    if test_config:
        app.config.update(test_config)

    # Refuse de démarrer avec une clé absente ou triviale (sessions et CSRF en dépendent).
    if (app.config.get("SECRET_KEY") or "") in _WEAK_SECRETS:
        raise RuntimeError("SECRET_KEY absente ou trop faible : définissez-la dans .env.")

    if not app.config.get("DATABASE"):
        os.makedirs(app.instance_path, exist_ok=True)
        app.config["DATABASE"] = os.path.join(app.instance_path, "webmail.db")

    # Logs JSON + traces d'abord : l'instrumentation SQLite doit précéder la 1re connexion.
    observability.init_app(app)
    observability.init_tracing(app)

    csrf.init_app(app)
    limiter.init_app(app)
    app.teardown_appcontext(db.close_db)
    db.init_db(app)
    security.init_app(app)

    app.register_blueprint(auth.bp)
    app.register_blueprint(mail.bp)
    app.register_blueprint(health.bp)

    _register_error_handlers(app)
    return app


def _register_error_handlers(app: Flask) -> None:
    @app.errorhandler(CSRFError)
    def csrf_error(_e):
        return render_template("error.html", code=400,
                               message="Jeton CSRF manquant ou invalide."), 400

    @app.errorhandler(404)
    def not_found(_e):
        return render_template("error.html", code=404, message="Page introuvable."), 404

    @app.errorhandler(429)
    def too_many(_e):
        if request.endpoint == "auth.login":
            observability.record_login("rate_limited")
            observability.log.warning("login rate limited", extra={
                "event": "login_rate_limited", "client_ip": request.remote_addr})
        return render_template("error.html", code=429,
                               message="Trop de tentatives. Réessayez dans une minute."), 429

    @app.errorhandler(500)
    def server_error(_e):
        observability.log.error("unhandled error", exc_info=_e, extra={"event": "server_error"})
        return render_template("error.html", code=500, message="Erreur interne."), 500
