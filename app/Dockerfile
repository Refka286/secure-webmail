# syntax=docker/dockerfile:1
# Image du Webmail : multi-stage, utilisateur non-root, healthcheck.
# Version de Python épinglée (même mineure que l'environnement de dev : 3.14).
ARG PYTHON_IMAGE=python:3.14.11-slim-trixie

# --- Étape 1 : installation des dépendances dans un venv isolé ---
FROM ${PYTHON_IMAGE} AS builder
ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1
RUN python -m venv /opt/venv
ENV PATH=/opt/venv/bin:$PATH
COPY requirements.txt /tmp/requirements.txt
RUN pip install -r /tmp/requirements.txt

# --- Étape 2 : image d'exécution minimale (pas de pip cache, pas d'outils de build) ---
FROM ${PYTHON_IMAGE} AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH=/opt/venv/bin:$PATH \
    DATABASE_PATH=/data/webmail.db

# Utilisateur système dédié, sans shell ; seul /data (la base) lui appartient.
RUN groupadd --system --gid 10001 webmail \
 && useradd --system --uid 10001 --gid webmail --no-create-home --shell /usr/sbin/nologin webmail \
 && mkdir -p /data \
 && chown webmail:webmail /data

COPY --from=builder /opt/venv /opt/venv
WORKDIR /srv
# Code possédé par root et non modifiable par le processus applicatif.
COPY webmail ./webmail
COPY wsgi.py gunicorn.conf.py ./

USER 10001:10001
# 8000 : application ; 9200 : métriques Prometheus (réseau interne uniquement)
EXPOSE 8000 9200
VOLUME ["/data"]

# Pas de curl dans l'image slim : on utilise Python pour la sonde.
HEALTHCHECK --interval=15s --timeout=3s --start-period=15s --retries=3 \
  CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=2).status == 200 else 1)"]

CMD ["gunicorn", "-c", "gunicorn.conf.py", "wsgi:app"]
