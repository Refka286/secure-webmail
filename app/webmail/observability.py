"""Observabilité du Webmail : métriques Prometheus, logs JSON, RUM et traces OpenTelemetry.

Les trois signaux partagent le même `trace_id` :
- les traces partent vers Alloy (OTLP/HTTP) puis Tempo ;
- chaque ligne de log JSON contient `trace_id` / `span_id` => lien Loki -> Tempo dans Grafana ;
- les métriques sont exposées sur un port interne dédié (METRICS_PORT, voir gunicorn.conf.py),
  jamais sur le port public de l'application.
"""

import json
import logging
import math
import os
import sys
import threading
import time
from datetime import UTC, datetime

from flask import Blueprint, current_app, g, jsonify, request
from opentelemetry import trace
from prometheus_client import Counter, Gauge, Histogram

from .extensions import limiter

# --------------------------------------------------------------------------------------------
# Métriques Prometheus
# --------------------------------------------------------------------------------------------
# Buckets choisis pour l'Apdex avec T = 0,3 s : il faut une borne exactement à T (satisfait)
# et à 4T = 1,2 s (toléré). Les autres bornes servent aux percentiles p50/p95/p99.
APDEX_T = 0.3
LATENCY_BUCKETS = (0.01, 0.025, 0.05, 0.1, 0.2, 0.3, 0.5, 0.75, 1.2, 2.5, 5.0, 10.0)
RUM_BUCKETS = (0.1, 0.25, 0.5, 0.75, 1.0, 1.5, 2.0, 3.0, 5.0, 8.0, 15.0)

HTTP_REQUESTS = Counter(
    "http_requests_total", "Requêtes HTTP traitées.", ["method", "endpoint", "status"])
HTTP_DURATION = Histogram(
    "http_request_duration_seconds", "Durée de traitement des requêtes HTTP.",
    ["method", "endpoint"], buckets=LATENCY_BUCKETS)
LOGIN_ATTEMPTS = Counter(
    "webmail_login_attempts_total",
    "Tentatives de connexion (success, failure, rate_limited).", ["result"])
EMAILS_SENT = Counter("webmail_emails_sent_total", "Mails envoyés.")
ACTIVE_SESSIONS = Gauge(
    "webmail_active_sessions",
    "Utilisateurs distincts actifs pendant la durée de vie d'une session (30 min).")
RUM_PAGE_LOAD = Histogram(
    "webmail_rum_page_load_seconds", "RUM : temps de chargement complet vu par le navigateur.",
    ["page"], buckets=RUM_BUCKETS)
RUM_TTFB = Histogram(
    "webmail_rum_ttfb_seconds", "RUM : Time To First Byte vu par le navigateur.",
    ["page"], buckets=RUM_BUCKETS)
RUM_DOM_READY = Histogram(
    "webmail_rum_dom_ready_seconds", "RUM : DOMContentLoaded vu par le navigateur.",
    ["page"], buckets=RUM_BUCKETS)

# Sessions côté client (cookie signé) : le serveur ne connaît pas la liste des sessions.
# Approximation honnête : nombre d'utilisateurs vus sur les 30 dernières minutes
# (cohérent car Gunicorn n'a qu'un seul worker).
SESSION_WINDOW_S = 30 * 60
_last_seen: dict[int, float] = {}
_last_seen_lock = threading.Lock()


def _count_active_sessions() -> int:
    cutoff = time.monotonic() - SESSION_WINDOW_S
    with _last_seen_lock:
        for uid in [u for u, t in _last_seen.items() if t < cutoff]:
            del _last_seen[uid]
        return len(_last_seen)


ACTIVE_SESSIONS.set_function(_count_active_sessions)


def touch_session(user_id: int) -> None:
    with _last_seen_lock:
        _last_seen[user_id] = time.monotonic()


def end_session(user_id: int | None) -> None:
    if user_id is not None:
        with _last_seen_lock:
            _last_seen.pop(user_id, None)


def record_login(result: str) -> None:
    LOGIN_ATTEMPTS.labels(result=result).inc()


def record_email_sent() -> None:
    EMAILS_SENT.inc()


# --------------------------------------------------------------------------------------------
# Logs JSON (stdout -> Docker -> Alloy -> Loki)
# --------------------------------------------------------------------------------------------
# Liste BLANCHE des champs ajoutés au log : rien d'autre ne peut fuiter (mot de passe, corps
# de mail, cookies...) même si un développeur passe un `extra=` maladroit.
_LOG_FIELDS = ("event", "user", "method", "endpoint", "path", "status", "duration_ms",
               "client_ip", "target_user")


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        entry = {
            "timestamp": datetime.fromtimestamp(record.created, UTC)
            .isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        ctx = trace.get_current_span().get_span_context()
        if ctx.is_valid:
            entry["trace_id"] = format(ctx.trace_id, "032x")
            entry["span_id"] = format(ctx.span_id, "016x")
        for field in _LOG_FIELDS:
            value = getattr(record, field, None)
            if value is not None:
                entry[field] = value
        if record.exc_info:
            entry["exception"] = self.formatException(record.exc_info)
        return json.dumps(entry, ensure_ascii=False)


def configure_logging(level: str | None = None) -> None:
    """Un seul handler JSON sur stdout pour toute l'application (idempotent)."""
    root = logging.getLogger()
    root.setLevel((level or os.environ.get("LOG_LEVEL", "INFO")).upper())
    if not any(isinstance(h.formatter, JsonFormatter) for h in root.handlers):
        handler = logging.StreamHandler(sys.stdout)
        handler.setFormatter(JsonFormatter())
        root.handlers = [handler]


log = logging.getLogger("webmail")
access_log = logging.getLogger("webmail.access")

# Sondes appelées en boucle par Docker / blackbox : pas de log d'accès (bruit), mais métriques OK.
_QUIET_ENDPOINTS = {"health.healthz", "health.readyz", "static"}


# --------------------------------------------------------------------------------------------
# Traces OpenTelemetry
# --------------------------------------------------------------------------------------------
def init_tracing(app) -> None:
    """Active les traces seulement si un collecteur est configuré (pas en tests ni en dev)."""
    if app.testing or not os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT"):
        return
    # Imports locaux : le SDK n'est chargé que s'il sert.
    from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
    from opentelemetry.instrumentation.flask import FlaskInstrumentor
    from opentelemetry.instrumentation.sqlite3 import SQLite3Instrumentor
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import BatchSpanProcessor

    resource = Resource.create({
        "service.name": os.environ.get("OTEL_SERVICE_NAME", "webmail"),
        "deployment.environment": os.environ.get("DEPLOY_ENV", "local"),
    })
    provider = TracerProvider(resource=resource)
    # Export asynchrone par lots : le traçage n'ajoute pas de latence aux requêtes.
    provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter()))
    trace.set_tracer_provider(provider)
    # Une span par requête HTTP (+ une span enfant par requête SQL). Les requêtes SQL
    # sont paramétrées : la span contient "... LIKE ?" et jamais les valeurs (contenu des mails).
    FlaskInstrumentor().instrument_app(app, excluded_urls="healthz,readyz,static")
    SQLite3Instrumentor().instrument()
    log.info("tracing enabled", extra={"event": "startup"})


# --------------------------------------------------------------------------------------------
# Hooks Flask : mesure de chaque requête + log d'accès
# --------------------------------------------------------------------------------------------
def _endpoint_label() -> str:
    # Gabarit de route (/mail/<int:email_id>) et non l'URL réelle : cardinalité bornée.
    return request.url_rule.rule if request.url_rule is not None else "unmatched"


def init_app(app) -> None:
    configure_logging(app.config.get("LOG_LEVEL"))

    @app.before_request
    def _start_timer():
        g._obs_start = time.perf_counter()

    @app.after_request
    def _observe(response):
        start = g.pop("_obs_start", None)
        duration = time.perf_counter() - start if start is not None else 0.0
        endpoint = _endpoint_label()
        HTTP_REQUESTS.labels(request.method, endpoint, str(response.status_code)).inc()
        HTTP_DURATION.labels(request.method, endpoint).observe(duration)

        user = g.get("user")
        if user is not None:
            touch_session(user["id"])
        if request.endpoint not in _QUIET_ENDPOINTS:
            level = logging.ERROR if response.status_code >= 500 else logging.INFO
            access_log.log(level, "request", extra={
                "event": "http_request",
                "user": user["username"] if user is not None else None,
                "method": request.method,
                "endpoint": endpoint,
                "path": request.path,
                "status": response.status_code,
                "duration_ms": round(duration * 1000, 2),
                "client_ip": request.remote_addr,
            })
        return response

    app.register_blueprint(rum_bp)


# --------------------------------------------------------------------------------------------
# RUM : le navigateur (static/rum.js) envoie ses mesures Navigation Timing
# --------------------------------------------------------------------------------------------
rum_bp = Blueprint("rum", __name__)
RUM_MAX_SECONDS = 60.0


def _valid_seconds(value) -> float | None:
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    value = float(value)
    return value if math.isfinite(value) and 0 <= value <= RUM_MAX_SECONDS else None


@rum_bp.route("/rum", methods=["POST"])
@limiter.limit("60 per minute")
def rum():
    # Protégé par CSRF (en-tête X-CSRFToken envoyé par rum.js) et limité en débit :
    # un tiers ne peut pas polluer les métriques depuis un autre site.
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify(error="invalid payload"), 400
    page = data.get("page")
    # Le label `page` doit être un endpoint connu : sinon un attaquant pourrait créer
    # une infinité de séries Prometheus (explosion de cardinalité = déni de service).
    if not isinstance(page, str) or page not in current_app.view_functions:
        return jsonify(error="unknown page"), 400
    values = {k: _valid_seconds(data.get(k)) for k in ("load", "ttfb", "dom")}
    if values["load"] is None:
        return jsonify(error="invalid timing"), 400
    RUM_PAGE_LOAD.labels(page=page).observe(values["load"])
    if values["ttfb"] is not None:
        RUM_TTFB.labels(page=page).observe(values["ttfb"])
    if values["dom"] is not None:
        RUM_DOM_READY.labels(page=page).observe(values["dom"])
    return "", 204
