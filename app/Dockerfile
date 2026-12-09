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
RUN pip install -r /tmp/requirements.txt \
 # pip n'est utile qu'à l'installation : on le retire du venv copié dans l'image finale.
 # (pip embarque une copie de setuptools 70.3.0 => CVE-2025-47273, HIGH, vue par Trivy.)
 && pip uninstall -y pip

# --- Étape 2 : image d'exécution minimale (pas de pip, pas d'outils de build) ---
FROM ${PYTHON_IMAGE} AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH=/opt/venv/bin:$PATH \
    DATABASE_PATH=/data/webmail.db

# Réduction des vulnérabilités à la source :
# - apt-get upgrade : applique les correctifs Debian publiés depuis la construction de l'image
#   de base (les CVE sans correctif restent : elles sont suivies en WARN par le security gate) ;
# - suppression du pip système : aucun gestionnaire de paquets Python à l'exécution
#   (surface d'attaque réduite + CVE de sa copie embarquée de setuptools).
RUN apt-get update \
 && apt-get upgrade -y --no-install-recommends \
 && rm -rf /var/lib/apt/lists/* \
 && python -m pip uninstall -y pip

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
