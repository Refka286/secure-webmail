# syntax=docker/dockerfile:1
# security-exporter : expose le résultat du security gate en métriques Prometheus (port 9300).
# Même image de base que le Webmail (une seule base à maintenir et à scanner).
FROM python:3.14.11-slim-trixie

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

COPY requirements.txt /tmp/requirements.txt
# Correctifs Debian disponibles + dépendance unique, puis retrait de pip (inutile à l'exécution).
RUN apt-get update \
 && apt-get upgrade -y --no-install-recommends \
 && rm -rf /var/lib/apt/lists/* \
 && python -m pip install -r /tmp/requirements.txt \
 && python -m pip uninstall -y pip \
 && rm /tmp/requirements.txt

WORKDIR /srv
COPY exporter.py .

# Utilisateur non-root sans droits (aucun fichier à écrire).
USER 65534:65534
EXPOSE 9300

HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
  CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:9300/metrics', timeout=2).status == 200 else 1)"]

CMD ["python", "exporter.py"]
