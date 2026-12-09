"""security-exporter : pont AppSec -> observabilité.

Lit le résultat du security gate (security-summary.json) et l'expose en métriques Prometheus.
Deux sources possibles (variable SECURITY_EXPORTER_MODE) :

  local  : lit ./security-reports/security-summary.json (produit par scripts/local-scan.ps1),
           monté en lecture seule dans le conteneur ; démo hors ligne.
  github : interroge l'API GitHub (token fine-grained en LECTURE SEULE) : dernier run terminé
           de devsecops.yml sur main, téléchargement de l'artefact security-summary.

La source est relue toutes les REFRESH_SECONDS en arrière-plan (pas à chaque scrape :
on ne sollicite pas l'API GitHub toutes les 15 s). En cas d'erreur, les dernières valeurs
connues restent exposées et appsec_exporter_last_refresh_success passe à 0.
"""

from __future__ import annotations

import io
import json
import logging
import os
import threading
import time
import urllib.request
import zipfile
from datetime import datetime
from pathlib import Path

from prometheus_client import REGISTRY, start_http_server
from prometheus_client.core import GaugeMetricFamily

log = logging.getLogger("security-exporter")

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN")
# Outils du pipeline -> catégorie : séries à 0 exposées même sans résultat (« 0 » n'est pas
# « absent » : un panneau Grafana ou une alerte doit voir la valeur 0).
TOOL_CATEGORY = {
    "gitleaks": "secrets", "semgrep": "sast", "bandit": "sast", "pip-audit": "sca",
    "trivy-fs": "sca", "trivy-image": "image", "zap": "dast",
}
GATE_CODE = {"PASS": 0, "WARN": 1, "FAIL": 2}
API = "https://api.github.com"


def _ts(iso: str | None) -> float | None:
    if not iso:
        return None
    return datetime.fromisoformat(iso.replace("Z", "+00:00")).timestamp()


# ------------------------------------------------------------------------------- sources
class LocalSource:
    def __init__(self, path: Path):
        self.path = path

    def fetch(self) -> tuple[dict, dict]:
        summary = json.loads(self.path.read_text(encoding="utf-8"))
        return summary, {"source": str(self.path), "run_id": summary.get("run_id") or "local"}


class GitHubSource:
    """Dernier run terminé de devsecops.yml sur main qui a produit security-summary."""

    def __init__(self, repository: str, token: str, workflow: str = "devsecops.yml",
                 branch: str = "main", opener=urllib.request.urlopen):
        if not repository or "/" not in repository:
            raise ValueError("GITHUB_REPOSITORY doit être au format owner/repo")
        if not token:
            raise ValueError("GITHUB_TOKEN manquant (token fine-grained en lecture seule)")
        self.repository, self.token = repository, token
        self.workflow, self.branch, self.opener = workflow, branch, opener
        # (run_id, summary) du dernier artefact lu : pas de re-téléchargement du même run.
        self._cache: tuple[int, dict] | None = None

    def _get(self, url: str) -> bytes:
        req = urllib.request.Request(url, headers={
            "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "security-exporter"})
        # « unredirected » : le token n'est PAS renvoyé lors de la redirection vers le stockage
        # des artefacts (URL pré-signée d'un autre domaine).
        req.add_unredirected_header("Authorization", f"Bearer {self.token}")
        with self.opener(req, timeout=20) as resp:
            return resp.read()

    def _json(self, path: str) -> dict:
        return json.loads(self._get(f"{API}{path}"))

    def fetch(self) -> tuple[dict, dict]:
        runs = self._json(f"/repos/{self.repository}/actions/workflows/{self.workflow}/runs"
                          f"?branch={self.branch}&status=completed&per_page=10")["workflow_runs"]
        for run in runs:
            artifacts = self._json(f"/repos/{self.repository}/actions/runs/{run['id']}"
                                   "/artifacts?name=security-summary")["artifacts"]
            artifact = next((a for a in artifacts if not a.get("expired")), None)
            if artifact is None:
                continue            # run annulé avant le gate, ou artefact expiré : run précédent
            if self._cache and self._cache[0] == run["id"]:
                summary = self._cache[1]
            else:
                archive = zipfile.ZipFile(io.BytesIO(self._get(artifact["archive_download_url"])))
                summary = json.loads(archive.read("security-summary.json"))
                self._cache = (run["id"], summary)
            started, ended = _ts(run.get("run_started_at")), _ts(run.get("updated_at"))
            if started and ended and summary.get("pipeline_duration_seconds") is None:
                summary = {**summary, "pipeline_duration_seconds": max(0.0, ended - started)}
            return summary, {"source": run["html_url"], "run_id": str(run["id"]),
                             "conclusion": run.get("conclusion") or ""}
        raise LookupError(f"aucun run de {self.workflow} sur {self.branch} avec security-summary")


# ------------------------------------------------------------------------------- métriques
class SecurityCollector:
    def __init__(self, source, mode: str):
        self.source, self.mode = source, mode
        self.summary: dict | None = None
        self.meta: dict = {}
        self.last_success = 0.0
        self.ok = False
        self.lock = threading.Lock()

    def refresh(self) -> None:
        try:
            summary, meta = self.source.fetch()
        except Exception as exc:  # noqa: BLE001 — toute erreur de source => métrique d'échec
            log.error("échec de rafraîchissement (%s) : %s", self.mode, exc)
            with self.lock:
                self.ok = False
            return
        with self.lock:
            self.summary, self.meta, self.ok = summary, meta, True
            self.last_success = time.time()
        log.info("résumé chargé : décision=%s branche=%s run=%s", summary.get("decision"),
                 summary.get("branch"), meta.get("run_id"))

    def collect(self):
        with self.lock:
            summary, meta, ok, last = self.summary, self.meta, self.ok, self.last_success

        up = GaugeMetricFamily("appsec_exporter_last_refresh_success",
                               "1 si la dernière lecture de la source a réussi", labels=["mode"])
        up.add_metric([self.mode], 1 if ok else 0)
        yield up
        refreshed = GaugeMetricFamily("appsec_exporter_last_success_timestamp_seconds",
                                      "Date de la dernière lecture réussie de la source",
                                      labels=["mode"])
        refreshed.add_metric([self.mode], last)
        yield refreshed
        if summary is None:
            return

        findings = GaugeMetricFamily(
            "appsec_findings", "Vulnérabilités ouvertes (hors exceptions) du dernier scan",
            labels=["tool", "severity", "category"])
        values = {(t, s, c): 0 for t, c in TOOL_CATEGORY.items() for s in SEVERITIES}
        for item in summary.get("series", []):
            values[(item["tool"], item["severity"], item["category"])] = item["count"]
        for labels, count in sorted(values.items()):
            findings.add_metric(list(labels), count)
        yield findings

        gate = GaugeMetricFamily("appsec_gate_status",
                                 "Décision du security gate : 0 = PASS, 1 = WARN, 2 = FAIL",
                                 labels=["branch"])
        gate.add_metric([summary.get("branch", "unknown")],
                        GATE_CODE.get(summary.get("decision"), 2))
        yield gate

        scanned = _ts(summary.get("generated_at"))
        if scanned:
            yield GaugeMetricFamily("appsec_last_scan_timestamp_seconds",
                                    "Date (epoch) du dernier scan de sécurité", value=scanned)
        if summary.get("pipeline_duration_seconds") is not None:
            yield GaugeMetricFamily("appsec_pipeline_duration_seconds",
                                    "Durée du dernier pipeline / scan de sécurité",
                                    value=float(summary["pipeline_duration_seconds"]))

        exceptions = summary.get("exceptions") or {}
        yield GaugeMetricFamily("appsec_exceptions_active", "Exceptions de sécurité en vigueur",
                                value=len(exceptions.get("active", [])))
        yield GaugeMetricFamily("appsec_exceptions_expired",
                                "Exceptions expirées (ignorées) encore présentes dans le fichier",
                                value=len(exceptions.get("expired", [])))

        info = GaugeMetricFamily("appsec_scan_info", "Contexte du dernier scan exposé",
                                 labels=["mode", "repository", "branch", "commit", "run_id",
                                         "decision"])
        info.add_metric([self.mode, summary.get("repository", ""), summary.get("branch", ""),
                         (summary.get("commit") or "")[:12], meta.get("run_id", ""),
                         summary.get("decision", "")], 1)
        yield info


def build_source(mode: str):
    if mode == "local":
        return LocalSource(Path(os.environ.get("SECURITY_SUMMARY_PATH",
                                               "/reports/security-summary.json")))
    if mode == "github":
        return GitHubSource(os.environ.get("GITHUB_REPOSITORY", ""),
                            os.environ.get("GITHUB_TOKEN", ""),
                            branch=os.environ.get("GITHUB_BRANCH", "main"))
    raise ValueError(f"SECURITY_EXPORTER_MODE inconnu : {mode!r} (local | github)")


def settings(env) -> tuple[str, int]:
    """Mode et intervalle de rafraîchissement ; une variable vide (compose) = valeur par défaut."""
    mode = (env.get("SECURITY_EXPORTER_MODE") or "local").strip().lower()
    default = 300 if mode == "github" else 30
    return mode, int(env.get("REFRESH_SECONDS") or default)


def main() -> None:
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"),
                        format='{"time":"%(asctime)s","level":"%(levelname)s",'
                               '"logger":"%(name)s","message":"%(message)s"}')
    mode, interval = settings(os.environ)
    collector = SecurityCollector(build_source(mode), mode)
    REGISTRY.register(collector)
    port = int(os.environ.get("PORT", "9300"))
    start_http_server(port)
    log.info("security-exporter démarré : mode=%s port=%s rafraîchissement=%ss", mode, port,
             interval)
    while True:
        collector.refresh()
        time.sleep(interval)


if __name__ == "__main__":
    main()
