"""Tests du security-exporter : métriques en mode local et en mode GitHub (API simulée)."""

import io
import json
import zipfile
from datetime import UTC, datetime

import pytest
from prometheus_client import CollectorRegistry, generate_latest
from prometheus_client.parser import text_string_to_metric_families

import exporter

SUMMARY = {
    "repository": "owner/repo", "branch": "main", "commit": "abc123def4567890",
    "generated_at": "2026-12-09T12:00:00Z", "pipeline_duration_seconds": None,
    "decision": "WARN",
    "series": [{"tool": "trivy-image", "severity": "HIGH", "category": "image", "count": 47}],
    "exceptions": {"active": [{"id": "A"}], "expired": [{"id": "B"}, {"id": "C"}], "invalid": []},
}


def scrape(collector) -> str:
    registry = CollectorRegistry()
    registry.register(collector)
    return generate_latest(registry).decode()


def test_local_mode_exposes_all_appsec_metrics(tmp_path):
    path = tmp_path / "security-summary.json"
    path.write_text(json.dumps({**SUMMARY, "pipeline_duration_seconds": 95.0}), encoding="utf-8")
    collector = exporter.SecurityCollector(exporter.LocalSource(path), "local")
    collector.refresh()
    text = scrape(collector)

    assert 'appsec_findings{category="image",severity="HIGH",tool="trivy-image"} 47.0' in text
    # Outil sans résultat : série présente à 0 (et non absente).
    assert 'appsec_findings{category="secrets",severity="CRITICAL",tool="gitleaks"} 0.0' in text
    assert 'appsec_gate_status{branch="main"} 1.0' in text
    scanned = next(f for f in text_string_to_metric_families(text)
                   if f.name == "appsec_last_scan_timestamp_seconds").samples[0].value
    assert scanned == datetime(2026, 12, 9, 12, tzinfo=UTC).timestamp()
    assert "appsec_pipeline_duration_seconds 95.0" in text
    assert "appsec_exceptions_active 1.0" in text
    assert "appsec_exceptions_expired 2.0" in text
    assert 'appsec_exporter_last_refresh_success{mode="local"} 1.0' in text


def test_unreadable_source_keeps_last_values_and_reports_failure(tmp_path):
    path = tmp_path / "security-summary.json"
    path.write_text(json.dumps(SUMMARY), encoding="utf-8")
    collector = exporter.SecurityCollector(exporter.LocalSource(path), "local")
    collector.refresh()
    path.unlink()
    collector.refresh()
    text = scrape(collector)
    assert 'appsec_exporter_last_refresh_success{mode="local"} 0.0' in text
    assert 'appsec_gate_status{branch="main"} 1.0' in text


class FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def fake_github(runs, artifacts_by_run, summary):
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w") as zf:
        zf.writestr("security-summary.json", json.dumps(summary))
    calls = []

    def opener(req, timeout):
        calls.append(req)
        url = req.full_url
        if "/workflows/" in url:
            return FakeResponse(json.dumps({"workflow_runs": runs}).encode())
        if "/artifacts?" in url:
            run_id = int(url.split("/runs/")[1].split("/")[0])
            return FakeResponse(json.dumps({"artifacts": artifacts_by_run[run_id]}).encode())
        return FakeResponse(zbuf.getvalue())
    return opener, calls


def test_github_mode_reads_latest_run_with_a_summary():
    runs = [
        {"id": 2, "html_url": "u2", "run_started_at": "2026-12-09T11:00:00Z",
         "updated_at": "2026-12-09T11:01:00Z"},                         # annulé : pas d'artefact
        {"id": 1, "html_url": "u1", "run_started_at": "2026-12-09T10:00:00Z",
         "updated_at": "2026-12-09T10:04:00Z", "conclusion": "success"},
    ]
    artifacts = {2: [], 1: [{"archive_download_url": "https://api.github.com/zip/1"}]}
    opener, calls = fake_github(runs, artifacts, SUMMARY)
    source = exporter.GitHubSource("owner/repo", "token-value", opener=opener)
    collector = exporter.SecurityCollector(source, "github")
    collector.refresh()
    text = scrape(collector)

    assert "appsec_pipeline_duration_seconds 240.0" in text          # durée du run GitHub
    assert 'appsec_gate_status{branch="main"} 1.0' in text
    assert 'run_id="1"' in text
    assert "branch=main" in calls[0].full_url and "status=completed" in calls[0].full_url
    # Le token est envoyé à l'API mais jamais transmis lors d'une redirection.
    assert all(r.unredirected_hdrs.get("Authorization") == "Bearer token-value" for r in calls)
    assert all("Authorization" not in r.headers for r in calls)
    assert "token-value" not in text


def test_github_mode_does_not_redownload_the_same_run():
    runs = [{"id": 7, "html_url": "u", "run_started_at": None, "updated_at": None}]
    opener, calls = fake_github(runs, {7: [{"archive_download_url": "https://x/zip"}]}, SUMMARY)
    source = exporter.GitHubSource("owner/repo", "t", opener=opener)
    source.fetch()
    source.fetch()
    assert sum(1 for r in calls if r.full_url.endswith("/zip")) == 1


@pytest.mark.parametrize("repo,token", [("", "t"), ("owner/repo", "")])
def test_github_mode_requires_repository_and_token(repo, token):
    with pytest.raises(ValueError):
        exporter.GitHubSource(repo, token)


def test_empty_settings_fall_back_to_defaults():
    # docker compose transmet "" pour une variable de .env laissée vide.
    assert exporter.settings({"SECURITY_EXPORTER_MODE": "", "REFRESH_SECONDS": ""}) == ("local", 30)
    assert exporter.settings({"SECURITY_EXPORTER_MODE": "github"}) == ("github", 300)
    assert exporter.settings({"REFRESH_SECONDS": "5"}) == ("local", 5)
