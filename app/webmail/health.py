"""Sondes de santé : /healthz (le processus répond) et /readyz (la base est accessible)."""

from flask import Blueprint, jsonify

from .db import get_db
from .extensions import limiter

bp = Blueprint("health", __name__)


@bp.route("/healthz")
@limiter.exempt
def healthz():
    return jsonify(status="ok")


@bp.route("/readyz")
@limiter.exempt
def readyz():
    try:
        get_db().execute("SELECT 1").fetchone()
    except Exception:  # noqa: BLE001 - toute erreur DB => pas prêt
        return jsonify(status="unavailable", database="down"), 503
    return jsonify(status="ok", database="up")
