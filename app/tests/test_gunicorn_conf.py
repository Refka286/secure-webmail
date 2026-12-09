"""Vérifie la configuration Gunicorn sans lancer de serveur (ces erreurs ne se verraient
sinon qu'au démarrage du conteneur)."""

import importlib.util
import logging.config
from pathlib import Path

import pytest


def _load_conf():
    path = Path(__file__).resolve().parents[1] / "gunicorn.conf.py"
    spec = importlib.util.spec_from_file_location("gunicorn_conf", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_single_worker_with_threads():
    # 1 seul worker : le serveur /metrics (port 9200, ouvert dans post_worker_init) et les
    # compteurs de Flask-Limiter vivent dans un unique processus. 2 workers => conflit de port
    # sur 9200 et métriques partielles. On monte en charge avec les threads, pas les workers.
    conf = _load_conf()
    assert conf.workers == 1
    assert conf.worker_class == "gthread"
    assert conf.threads >= 2


def test_logconfig_dict_is_valid_with_gunicorn_defaults():
    glogging = pytest.importorskip("gunicorn.glogging")  # gunicorn ne s'importe pas sous Windows
    conf = _load_conf()
    # Même fusion que Gunicorn (glogging.Logger.setup).
    config = glogging.CONFIG_DEFAULTS.copy()
    config.update(conf.logconfig_dict)
    logging.config.dictConfig(config)
