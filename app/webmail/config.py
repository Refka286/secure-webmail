"""Configuration lue depuis les variables d'environnement (aucun secret en dur)."""

import os
from datetime import timedelta


def _bool(name: str, default: bool) -> bool:
    return os.environ.get(name, str(default)).strip().lower() in {"1", "true", "yes", "on"}


class Config:
    SECRET_KEY = os.environ.get("SECRET_KEY")
    SEED_PASSWORD = os.environ.get("SEED_PASSWORD")
    # None => <instance>/webmail.db (défini dans create_app)
    DATABASE = os.environ.get("DATABASE_PATH")

    # Cookies de session : inaccessibles au JS, envoyés seulement en navigation same-site.
    SESSION_COOKIE_NAME = "webmail_session"
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    # True derrière HTTPS ; paramétrable car la démo locale est en http://
    SESSION_COOKIE_SECURE = _bool("SESSION_COOKIE_SECURE", False)
    PERMANENT_SESSION_LIFETIME = timedelta(minutes=30)

    # CSRF (Flask-WTF) : jeton requis sur tous les POST.
    WTF_CSRF_TIME_LIMIT = 3600

    # Anti brute force sur /login (Flask-Limiter, stockage mémoire : 1 seul worker Gunicorn).
    LOGIN_RATE_LIMIT = os.environ.get("LOGIN_RATE_LIMIT", "5 per minute")
    RATELIMIT_STORAGE_URI = "memory://"
    RATELIMIT_HEADERS_ENABLED = True

    # Limite la taille des requêtes (évite les corps géants).
    MAX_CONTENT_LENGTH = 64 * 1024
