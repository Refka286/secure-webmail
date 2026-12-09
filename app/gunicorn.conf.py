"""Configuration Gunicorn.

Choix : 1 worker + 4 threads (gthread).
- Un seul processus => le compteur de Flask-Limiter (en mémoire) et les métriques Prometheus
  sont cohérents sans backend partagé (Redis) ni mode multiprocess de prometheus_client.
- Les threads suffisent pour une app I/O-bound (SQLite, réseau) et tiennent dans le budget RAM.
"""

import os

bind = "0.0.0.0:8000"
workers = 1
worker_class = "gthread"
threads = int(os.environ.get("GUNICORN_THREADS", "4"))
timeout = 30
graceful_timeout = 10
# Les logs d'accès seront émis en JSON par l'application (phase 2) : pas de doublon.
accesslog = None
errorlog = "-"
loglevel = os.environ.get("LOG_LEVEL", "info").lower()
# Socket d'administration de Gunicorn (>= 27) : inutile ici, désactivé (moins de surface d'attaque,
# et l'utilisateur non-root n'a pas de dossier personnel où le créer).
control_socket_disable = True
