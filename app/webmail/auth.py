"""Authentification : login / logout, hachage Argon2, sessions, contrôle d'accès."""

import functools

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from flask import (
    Blueprint,
    current_app,
    flash,
    g,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from . import models, observability
from .extensions import limiter

bp = Blueprint("auth", __name__)

# Argon2id (vainqueur de la Password Hashing Competition), paramètres par défaut OWASP-compatibles.
_hasher = PasswordHasher()
# Hash factice vérifié quand l'utilisateur n'existe pas : le temps de réponse est le même
# qu'avec un mauvais mot de passe => pas d'énumération des comptes par mesure du temps.
_DUMMY_HASH = _hasher.hash("timing-equalizer-not-a-real-password")


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def _check_password(stored_hash: str, password: str) -> bool:
    try:
        return _hasher.verify(stored_hash, password)
    except (VerificationError, InvalidHashError):
        return False


def login_required(view):
    @functools.wraps(view)
    def wrapped(**kwargs):
        if g.user is None:
            return redirect(url_for("auth.login"))
        return view(**kwargs)

    return wrapped


@bp.before_app_request
def load_logged_in_user():
    user_id = session.get("user_id")
    g.user = models.get_user_by_id(user_id) if user_id is not None else None


@bp.route("/login", methods=["GET", "POST"])
@limiter.limit(lambda: current_app.config["LOGIN_RATE_LIMIT"], methods=["POST"])
def login():
    if g.user is not None:
        return redirect(url_for("mail.inbox"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()[:64]
        password = request.form.get("password", "")[:256]
        user = models.get_user_by_username(username) if username else None

        if user is None:
            _check_password(_DUMMY_HASH, password)
        elif _check_password(user["password_hash"], password):
            # Nouvelle session à chaque connexion => pas de fixation de session.
            session.clear()
            session["user_id"] = user["id"]
            session.permanent = True
            if _hasher.check_needs_rehash(user["password_hash"]):
                models.update_password_hash(user["id"], hash_password(password))
            observability.record_login("success")
            observability.log.info("login success", extra={
                "event": "login_success", "user": username, "client_ip": request.remote_addr})
            return redirect(url_for("mail.inbox"))

        # Pour la détection de brute force (Loki) : identifiant visé + IP, jamais le mot de passe.
        observability.record_login("failure")
        observability.log.warning("login failure", extra={
            "event": "login_failure", "target_user": username, "client_ip": request.remote_addr})
        # Message générique : ne révèle pas si c'est l'identifiant ou le mot de passe.
        flash("Identifiant ou mot de passe incorrect.", "error")
        return render_template("login.html"), 401

    return render_template("login.html")


@bp.route("/logout", methods=["POST"])
def logout():
    observability.end_session(session.get("user_id"))
    session.clear()
    flash("Vous êtes déconnecté.", "info")
    return redirect(url_for("auth.login"))
