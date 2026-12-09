"""Security gate : lit TOUS les rapports des scanners, les normalise et produit un résumé.

Phase 3 (mode `collect`) : collecte + normalisation + récapitulatif, sans politique de blocage.
Le gate échoue seulement si un job amont du pipeline a échoué (tests rouges, outil en erreur).
Phase 4 : application de policy.yaml / exceptions.yaml => décision PASS / WARN / FAIL.

Format normalisé d'une vulnérabilité (identique quel que soit l'outil) :
    tool, category, rule, severity, title, file, line, cwe, package, fixed_version

Usage :
    python security/gate.py --reports reports --out security-summary.json \
        [--jobs '<toJSON(needs)>'] [--markdown "$GITHUB_STEP_SUMMARY"]
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections import Counter, defaultdict
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from pathlib import Path

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN")


def finding(tool: str, category: str, *, rule: str, severity: str, title: str = "",
            file: str = "", line: int | None = None, cwe: str = "", package: str = "",
            fixed_version: str = "") -> dict:
    severity = (severity or "UNKNOWN").upper()
    return {
        "tool": tool, "category": category, "rule": rule,
        "severity": severity if severity in SEVERITIES else "UNKNOWN",
        "title": title[:300], "file": file, "line": line, "cwe": cwe,
        "package": package, "fixed_version": fixed_version,
    }


def _first_cwe(values) -> str:
    """Extrait 'CWE-89' d'une chaîne ou d'une liste ("CWE-89: Improper Neutralization...")."""
    if isinstance(values, str | int):
        values = [values]
    for value in values or []:
        match = re.search(r"CWE-?(\d+)", str(value), re.IGNORECASE)
        if match:
            return f"CWE-{match.group(1)}"
        if isinstance(value, int) or str(value).isdigit():
            return f"CWE-{value}" if int(value) > 0 else ""
    return ""


# ------------------------------------------------------------------------------- parseurs
def parse_gitleaks(data: dict) -> Iterator[dict]:
    # SARIF : chaque résultat est un secret. Toute fuite est critique par nature.
    for run in data.get("runs", []):
        for res in run.get("results", []):
            loc = (res.get("locations") or [{}])[0].get("physicalLocation", {})
            yield finding(
                "gitleaks", "secrets", rule=res.get("ruleId", "secret"), severity="CRITICAL",
                title=res.get("message", {}).get("text", ""),
                file=loc.get("artifactLocation", {}).get("uri", ""),
                line=loc.get("region", {}).get("startLine"), cwe="CWE-798")


_SEMGREP_SEVERITY = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW"}


def parse_semgrep(data: dict) -> Iterator[dict]:
    for res in data.get("results", []):
        extra = res.get("extra", {})
        meta = extra.get("metadata", {})
        # Les règles récentes indiquent une criticité explicite ; sinon on mappe ERROR/WARNING/INFO.
        severity = (meta.get("impact") if meta.get("confidence") == "HIGH" else None) \
            or _SEMGREP_SEVERITY.get(extra.get("severity", ""), "UNKNOWN")
        yield finding(
            "semgrep", "sast", rule=res.get("check_id", ""), severity=severity,
            title=extra.get("message", ""), file=res.get("path", ""),
            line=res.get("start", {}).get("line"), cwe=_first_cwe(meta.get("cwe")))


def parse_bandit(data: dict) -> Iterator[dict]:
    for res in data.get("results", []):
        yield finding(
            "bandit", "sast", rule=f"{res.get('test_id')}:{res.get('test_name')}",
            severity=res.get("issue_severity", "UNKNOWN"), title=res.get("issue_text", ""),
            file=res.get("filename", ""), line=res.get("line_number"),
            cwe=_first_cwe((res.get("issue_cwe") or {}).get("id")))


def parse_pip_audit(data: dict) -> Iterator[dict]:
    # pip-audit ne fournit pas de score de criticité (seulement l'avis OSV/PYSEC) :
    # sévérité UNKNOWN, Trivy fs apporte la criticité CVSS pour les mêmes paquets.
    for dep in data.get("dependencies", []):
        for vuln in dep.get("vulns", []):
            yield finding(
                "pip-audit", "sca", rule=vuln.get("id", ""), severity="UNKNOWN",
                title=", ".join(vuln.get("aliases", [])) or vuln.get("description", "")[:120],
                file="app/requirements.txt", package=f"{dep.get('name')}=={dep.get('version')}",
                fixed_version=", ".join(vuln.get("fix_versions", [])))


def _parse_trivy(data: dict, tool: str, category: str) -> Iterator[dict]:
    for result in data.get("Results", []) or []:
        target = result.get("Target", "")
        for vuln in result.get("Vulnerabilities", []) or []:
            yield finding(
                tool, category, rule=vuln.get("VulnerabilityID", ""),
                severity=vuln.get("Severity", "UNKNOWN"), title=vuln.get("Title", ""),
                file=target, cwe=_first_cwe(vuln.get("CweIDs")),
                package=f"{vuln.get('PkgName')}=={vuln.get('InstalledVersion')}",
                fixed_version=vuln.get("FixedVersion", ""))
        for mis in result.get("Misconfigurations", []) or []:
            if mis.get("Status") == "FAIL":
                yield finding(
                    tool, "iac", rule=mis.get("ID", ""), severity=mis.get("Severity", "UNKNOWN"),
                    title=mis.get("Title", ""), file=target,
                    line=(mis.get("CauseMetadata") or {}).get("StartLine"))


def parse_trivy_fs(data: dict) -> Iterator[dict]:
    return _parse_trivy(data, "trivy-fs", "sca")


def parse_trivy_image(data: dict) -> Iterator[dict]:
    return _parse_trivy(data, "trivy-image", "image")


_ZAP_RISK = {"3": "HIGH", "2": "MEDIUM", "1": "LOW", "0": "INFO"}


def parse_zap(data: dict) -> Iterator[dict]:
    for site in data.get("site", []):
        for alert in site.get("alerts", []):
            instances = alert.get("instances") or [{}]
            yield finding(
                "zap", "dast", rule=str(alert.get("pluginid", "")),
                severity=_ZAP_RISK.get(str(alert.get("riskcode")), "UNKNOWN"),
                title=alert.get("name") or alert.get("alert", ""),
                file=instances[0].get("uri", site.get("@name", "")),
                cwe=_first_cwe(alert.get("cweid")))


# Rapport attendu -> parseur. Un rapport absent est signalé (outil non exécuté ou en erreur).
PARSERS: dict[str, Callable[[dict], Iterator[dict]]] = {
    "gitleaks.sarif": parse_gitleaks,
    "semgrep.json": parse_semgrep,
    "bandit.json": parse_bandit,
    "pip-audit.json": parse_pip_audit,
    "trivy-fs.json": parse_trivy_fs,
    "trivy-image.json": parse_trivy_image,
    "zap-baseline.json": parse_zap,
    "zap-full.json": parse_zap,
}


def collect(reports_dir: Path, expected: list[str]) -> tuple[list[dict], dict[str, str]]:
    findings: list[dict] = []
    status: dict[str, str] = {}
    for name in expected:
        path = reports_dir / name
        if not path.is_file():
            status[name] = "missing"
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            findings.extend(PARSERS[name](data))
            status[name] = "ok"
        except (json.JSONDecodeError, AttributeError, TypeError) as exc:
            status[name] = f"invalid: {exc}"
    return findings, status


def summarize(findings: list[dict]) -> dict[str, dict[str, int]]:
    counts: dict[str, Counter] = defaultdict(Counter)
    for f in findings:
        counts[f["tool"]][f["severity"]] += 1
    return {tool: {s: c[s] for s in SEVERITIES} for tool, c in sorted(counts.items())}


def markdown(summary: dict) -> str:
    lines = ["## 🛡️ Security gate", ""]
    lines.append(f"**Décision : `{summary['decision']}`** — {summary['decision_reason']}")
    lines += ["", "### Jobs du pipeline", "", "| Job | Résultat |", "|---|---|"]
    for job, result in summary["jobs"].items():
        icon = "✅" if result == "success" else "❌"
        lines.append(f"| {job} | {icon} {result} |")
    lines += ["", "### Vulnérabilités par outil et sévérité", "",
              "| Outil | " + " | ".join(SEVERITIES) + " | Total |",
              "|---|" + "---:|" * (len(SEVERITIES) + 1)]
    for tool, counts in summary["counts"].items():
        lines.append(f"| {tool} | " + " | ".join(str(counts[s]) for s in SEVERITIES)
                     + f" | {sum(counts.values())} |")
    if not summary["counts"]:
        lines.append("| _aucune_ | " + " | ".join("0" for _ in SEVERITIES) + " | 0 |")
    lines += ["", "### Rapports", "", "| Rapport | État |", "|---|---|"]
    for name, state in summary["reports"].items():
        lines.append(f"| `{name}` | {'✅' if state == 'ok' else '⚠️'} {state} |")
    top = [f for f in summary["findings"] if f["severity"] in ("CRITICAL", "HIGH")][:15]
    if top:
        lines += ["", "### CRITICAL / HIGH (15 premiers)", "",
                  "| Outil | Sévérité | Règle | Emplacement | Titre |", "|---|---|---|---|---|"]
        for f in top:
            where = f["package"] or f"{f['file']}:{f['line'] or ''}"
            title = f["title"].replace("|", "\\|").replace("\n", " ")[:100]
            lines.append(f"| {f['tool']} | {f['severity']} | `{f['rule']}` | `{where}` | {title} |")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--reports", type=Path, default=Path("reports"))
    parser.add_argument("--out", type=Path, default=Path("security-summary.json"))
    parser.add_argument("--expected", nargs="*", default=list(PARSERS)[:-1],
                        help="rapports attendus (défaut : tous sauf zap-full.json)")
    parser.add_argument("--jobs", default="{}", help="toJSON(needs) de GitHub Actions")
    parser.add_argument("--markdown", type=Path, help="fichier Markdown à compléter (Step Summary)")
    args = parser.parse_args(argv)

    findings, report_status = collect(args.reports, args.expected)
    jobs = {name: info.get("result", "unknown") for name, info in json.loads(args.jobs).items()}
    failed_jobs = [name for name, result in jobs.items() if result != "success"]

    if failed_jobs:
        decision, reason = "FAIL", f"job(s) en échec : {', '.join(failed_jobs)}"
    else:
        decision, reason = "NOT_EVALUATED", "collecte seule, politique de blocage en phase 4"

    summary = {
        "schema_version": 1,
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "repository": os.environ.get("GITHUB_REPOSITORY", "local"),
        "branch": os.environ.get("GITHUB_HEAD_REF") or os.environ.get("GITHUB_REF_NAME", "local"),
        "commit": os.environ.get("GITHUB_SHA", ""),
        "run_id": os.environ.get("GITHUB_RUN_ID", ""),
        "decision": decision,
        "decision_reason": reason,
        "jobs": jobs,
        "reports": report_status,
        "counts": summarize(findings),
        "total_findings": len(findings),
        "findings": findings,
    }
    args.out.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    md = markdown(summary)
    if args.markdown:
        with args.markdown.open("a", encoding="utf-8") as fh:
            fh.write(md)
    print(md)
    return 1 if decision == "FAIL" else 0


if __name__ == "__main__":
    sys.exit(main())
