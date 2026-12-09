"""Configuration Gunicorn.

Choix : 1 worker + 4 threads (gthread).
- Un seul processus => le compteur de Flask-Limiter (en mémoire) et les métriques Prometheus
  sont cohérents sans backend partagé (Redis) ni mode multiprocess de prometheus_client.
- Les threads suffisent pour une app I/O-bound (SQLite, réseau) et tiennent dans le budget RAM.
"""

import os

bind = "0.0.0.0:8000"
# NE PAS augmenter : /metrics (port 9200) et Flask-Limiter supposent un processus unique.
workers = 1
worker_class = "gthread"
threads = int(os.environ.get("GUNICORN_THREADS", "4"))
timeout = 30
graceful_timeout = 10
# Les logs d'accès sont émis en JSON par l'application (webmail.observability) : pas de doublon.
accesslog = None
errorlog = "-"
# Les logs de Gunicorn lui-même (démarrage, workers) passent aussi par le formateur JSON :
# toutes les lignes du conteneur sont parsables par Alloy/Loki.
# Gunicorn fusionne ce dict avec ses valeurs par défaut clé par clé (root, loggers, handlers,
# formatters) : chaque clé redéfinie doit donc être complète et cohérente.
logconfig_dict = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {"json": {"()": "webmail.observability.JsonFormatter"}},
    "handlers": {"stdout": {"class": "logging.StreamHandler", "formatter": "json",
                            "stream": "ext://sys.stdout"}},
    "root": {"handlers": ["stdout"], "level": "INFO"},
    "loggers": {
        "gunicorn.error": {"handlers": ["stdout"], "level": "INFO", "propagate": False,
                           "qualname": "gunicorn.error"},
        # Avec logconfig_dict, Gunicorn réactive son log d'accès : on le coupe car
        # l'application émet déjà un log d'accès JSON enrichi (user, trace_id, durée).
        "gunicorn.access": {"handlers": [], "level": "CRITICAL", "propagate": False,
                            "qualname": "gunicorn.access"},
    },
}
loglevel = os.environ.get("LOG_LEVEL", "info").lower()
# Socket d'administration de Gunicorn (>= 27) : inutile ici, désactivé (moins de surface d'attaque,
# et l'utilisateur non-root n'a pas de dossier personnel où le créer).
control_socket_disable = True


def post_worker_init(worker):
    """Démarre l'endpoint /metrics Prometheus dans le worker, sur un port INTERNE séparé.

    Pourquoi un port séparé : /metrics n'est pas publié sur le port de l'application (8000),
    donc ni les utilisateurs ni un scanner DAST n'y ont accès ; seul Prometheus, sur le réseau
    Docker, le lit. Dans le worker (et non le master) car c'est lui qui détient les compteurs.
    """
    port = os.environ.get("METRICS_PORT")
    if port:
        from prometheus_client import start_http_server

        start_http_server(int(port), addr="0.0.0.0")  # noqa: S104 - réseau Docker interne
        worker.log.info("Prometheus metrics on :%s/metrics", port)
