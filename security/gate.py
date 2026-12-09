"""Security gate : normalise TOUS les rapports des scanners et applique la politique de blocage.

Étapes :
  1. collecte : chaque rapport (Gitleaks, Semgrep, Bandit, pip-audit, Trivy fs/image, ZAP) est
     converti au même format :
         tool, category, rule, severity, title, file, line, cwe, package, fixed_version
  2. exceptions : security/exceptions.yaml (id, justification, owner, expires). Une exception
     expirée ou mal formée est ignorée (la vulnérabilité compte de nouveau) et signalée ;
  3. politique : security/policy.yaml attribue une action FAIL / WARN / INFO à chaque
     vulnérabilité selon sa catégorie, sa sévérité, le correctif disponible et la branche ;
  4. décision : l'action la plus grave => PASS / WARN / FAIL ;
  5. sorties : security-summary.json (lu par security-exporter), tableau Markdown pour le
     Step Summary GitHub, code de sortie (1 si FAIL, sinon 0).

Usage :
    python security/gate.py --reports reports --out security-summary.json \
        [--jobs '<toJSON(needs)>'] [--markdown "$GITHUB_STEP_SUMMARY"] [--branch main]
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections import Counter, defaultdict
from collections.abc import Callable, Iterator
from datetime import UTC, date, datetime
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN")
ACTIONS = ("FAIL", "WARN", "INFO")
RANK = {"PASS": 0, "INFO": 0, "WARN": 1, "FAIL": 2}
EXCEPTION_FIELDS = ("id", "justification", "owner", "expires")


def finding(tool: str, category: str, *, rule: str, severity: str, title: str = "",
            file: str = "", line: int | None = None, cwe: str = "", package: str = "",
            fixed_version: str = "", aliases: list[str] | None = None) -> dict:
    severity = (severity or "UNKNOWN").upper()
    return {
        "tool": tool, "category": category, "rule": rule,
        "severity": severity if severity in SEVERITIES else "UNKNOWN",
        "title": title[:300], "file": file, "line": line, "cwe": cwe,
        "package": package, "fixed_version": fixed_version, "aliases": aliases or [],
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
                fixed_version=", ".join(vuln.get("fix_versions", [])),
                aliases=list(vuln.get("aliases", [])))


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


# ------------------------------------------------------------------------------- politique
def load_yaml(path: Path) -> dict:
    return yaml.safe_load(path.read_text(encoding="utf-8")) or {}


def _as_date(value) -> date | None:
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    try:
        return date.fromisoformat(str(value))
    except ValueError:
        return None


def load_exceptions(raw: dict, today: date) -> dict[str, list[dict]]:
    """Trie les exceptions en actives / expirées / invalides (seules les actives s'appliquent)."""
    out: dict[str, list[dict]] = {"active": [], "expired": [], "invalid": []}
    for exc in raw.get("exceptions") or []:
        if not isinstance(exc, dict):
            out["invalid"].append({"id": str(exc), "problem": "entrée non structurée"})
            continue
        entry = {k: (v.isoformat() if isinstance(v, date) else v) for k, v in exc.items()}
        missing = [f for f in EXCEPTION_FIELDS if not str(exc.get(f) or "").strip()]
        expires = _as_date(exc.get("expires"))
        if missing:
            problem = f"champ(s) manquant(s) : {', '.join(missing)}"
            out["invalid"].append({**entry, "problem": problem})
        elif expires is None:
            out["invalid"].append({**entry, "problem": "date 'expires' invalide (AAAA-MM-JJ)"})
        elif expires < today:
            out["expired"].append(entry)
        else:
            out["active"].append(entry)
    return out


def _matches(exc: dict, f: dict) -> bool:
    ids = {f["rule"], f["rule"].split(":")[0], *f.get("aliases", [])}
    if str(exc["id"]) not in ids:
        return False
    if exc.get("tool") and exc["tool"] != f["tool"]:
        return False
    if exc.get("package") and exc["package"] != f["package"].split("==")[0]:
        return False
    return not (exc.get("file") and exc["file"] != f["file"])


def action_for(f: dict, policy: dict, branch: str) -> str:
    """Action de la politique pour une vulnérabilité : FAIL, WARN ou INFO."""
    escalate = policy.get("escalate_cwe") or {}
    if f["category"] in escalate.get("categories", []) and f["cwe"] in escalate.get("cwes", []):
        return str(escalate.get("action", "FAIL")).upper()
    rules = (policy.get("rules") or {}).get(f["category"])
    if rules is None:
        return str(policy.get("default_action", "WARN")).upper()
    rule = rules.get(f["severity"], rules.get("default", "INFO"))
    if isinstance(rule, dict):
        if "with_fix" in rule:
            rule = rule["with_fix"] if f["fixed_version"] else rule["without_fix"]
        else:
            protected = branch == policy.get("protected_branch", "main")
            rule = rule["main"] if protected else rule["other"]
    return str(rule).upper()


def evaluate(findings: list[dict], report_status: dict[str, str], jobs: dict[str, str],
             policy: dict, exceptions: dict[str, list[dict]], branch: str) -> tuple[str, list[str]]:
    """Ajoute 'action' (et 'exception') à chaque vulnérabilité ; renvoie (décision, raisons)."""
    gate_cfg = policy.get("gate") or {}
    reasons: list[tuple[str, str]] = []

    for f in findings:
        exc = next((e for e in exceptions["active"] if _matches(e, f)), None)
        if exc:
            f["action"], f["exception"] = "EXCEPTED", exc["id"]
        else:
            f["action"] = action_for(f, policy, branch)

    by_action = Counter(f["action"] for f in findings)
    for action in ("FAIL", "WARN"):
        if by_action[action]:
            reasons.append((action, f"{by_action[action]} vulnérabilité(s) classée(s) {action}"))

    failed_jobs = [name for name, result in jobs.items() if result != "success"]
    if failed_jobs:
        reasons.append((gate_cfg.get("failed_job", "FAIL"),
                        f"job(s) en échec : {', '.join(failed_jobs)}"))
    bad_reports = [name for name, state in report_status.items() if state != "ok"]
    if bad_reports:
        reasons.append((gate_cfg.get("missing_report", "FAIL"),
                        f"rapport(s) absent(s) ou invalide(s) : {', '.join(bad_reports)}"))
    if exceptions["expired"]:
        ids = ", ".join(str(e["id"]) for e in exceptions["expired"])
        reasons.append((gate_cfg.get("expired_exception", "WARN"),
                        f"exception(s) expirée(s), ignorée(s) : {ids}"))
    if exceptions["invalid"]:
        ids = ", ".join(str(e.get("id", "?")) for e in exceptions["invalid"])
        reasons.append((gate_cfg.get("invalid_exception", "WARN"),
                        f"exception(s) invalide(s), ignorée(s) : {ids}"))

    level = max((RANK.get(str(a).upper(), 1) for a, _ in reasons), default=0)
    decision = {0: "PASS", 1: "WARN", 2: "FAIL"}[level]
    ordered = sorted(reasons, key=lambda r: -RANK.get(str(r[0]).upper(), 1))
    return decision, [f"[{str(a).upper()}] {text}" for a, text in ordered]


# ------------------------------------------------------------------------------- sorties
def summarize(findings: list[dict]) -> dict[str, dict[str, int]]:
    """Vulnérabilités ouvertes (hors exceptions) par outil et sévérité."""
    counts: dict[str, Counter] = defaultdict(Counter)
    for f in findings:
        if f["action"] != "EXCEPTED":
            counts[f["tool"]][f["severity"]] += 1
    return {tool: {s: c[s] for s in SEVERITIES} for tool, c in sorted(counts.items())}


def series(findings: list[dict]) -> list[dict]:
    """Séries prêtes pour Prometheus : appsec_findings{tool,severity,category}."""
    counts = Counter((f["tool"], f["severity"], f["category"])
                     for f in findings if f["action"] != "EXCEPTED")
    return [{"tool": t, "severity": s, "category": c, "count": n}
            for (t, s, c), n in sorted(counts.items())]


def _cell(text: str, limit: int = 90) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")[:limit]


ICON = {"PASS": "🟢", "WARN": "🟠", "FAIL": "🔴"}


def markdown(summary: dict) -> str:
    d = summary["decision"]
    scope = "main" if summary["policy_scope"] == "main" else "branche de feature"
    lines = [f"## 🛡️ Security gate : {ICON[d]} {d}", "",
             f"Branche `{summary['branch']}` — règles DAST « {scope} »", ""]
    lines += [f"- {r}" for r in summary["reasons"]] or ["- aucune vulnérabilité bloquante"]

    lines += ["", "### Vulnérabilités par outil et action", "",
              "| Outil | 🔴 FAIL | 🟠 WARN | ⚪ INFO | ✅ Exception | Total |",
              "|---|---:|---:|---:|---:|---:|"]
    for tool, acts in summary["actions"].items():
        lines.append(f"| {tool} | {acts['FAIL']} | {acts['WARN']} | {acts['INFO']} | "
                     f"{acts['EXCEPTED']} | {sum(acts.values())} |")
    if not summary["actions"]:
        lines.append("| _aucune_ | 0 | 0 | 0 | 0 | 0 |")

    lines += ["", "### Vulnérabilités ouvertes par sévérité", "",
              "| Outil | " + " | ".join(SEVERITIES) + " |", "|---|" + "---:|" * len(SEVERITIES)]
    for tool, counts in summary["counts"].items():
        lines.append(f"| {tool} | " + " | ".join(str(counts[s]) for s in SEVERITIES) + " |")

    for action, limit in (("FAIL", 20), ("WARN", 15)):
        items = [f for f in summary["findings"] if f["action"] == action]
        if items:
            lines += ["", f"### {ICON[action]} {action} ({len(items)}, "
                          f"{min(limit, len(items))} premières)", "",
                      "| Outil | Sévérité | Règle | Emplacement | Correctif | Titre |",
                      "|---|---|---|---|---|---|"]
            for f in items[:limit]:
                where = f["package"] or f"{f['file']}:{f['line'] or ''}"
                lines.append(f"| {f['tool']} | {f['severity']} | `{f['rule']}` | "
                             f"`{_cell(where, 60)}` | {_cell(f['fixed_version'] or '—', 30)} | "
                             f"{_cell(f['title'])} |")

    exc = summary["exceptions"]
    lines += ["", f"### Exceptions : {len(exc['active'])} active(s), {len(exc['expired'])} "
                  f"expirée(s), {len(exc['invalid'])} invalide(s)"]
    if any(exc.values()):
        lines += ["", "| État | Id | Owner | Expire | Détail |", "|---|---|---|---|---|"]
        for state, label in (("active", "✅ active"), ("expired", "⚠️ expirée (ignorée)"),
                             ("invalid", "⚠️ invalide (ignorée)")):
            for e in exc[state]:
                detail = e.get("problem") or e.get("justification", "")
                lines.append(f"| {label} | `{e.get('id', '?')}` | {e.get('owner', '')} | "
                             f"{e.get('expires', '')} | {_cell(detail)} |")

    lines += ["", "<details><summary>Jobs et rapports</summary>", "",
              "| Job | Résultat |", "|---|---|"]
    for job, result in summary["jobs"].items():
        lines.append(f"| {job} | {'✅' if result == 'success' else '❌'} {result} |")
    lines += ["", "| Rapport | État |", "|---|---|"]
    for name, state in summary["reports"].items():
        lines.append(f"| `{name}` | {'✅' if state == 'ok' else '⚠️'} {state} |")
    lines += ["", "</details>"]
    return "\n".join(lines) + "\n"


def build_summary(findings, report_status, jobs, policy, exceptions, branch, *,
                  duration: float | None = None) -> dict:
    decision, reasons = evaluate(findings, report_status, jobs, policy, exceptions, branch)
    actions: dict[str, Counter] = defaultdict(Counter)
    for f in findings:
        actions[f["tool"]][f["action"]] += 1
    protected = branch == policy.get("protected_branch", "main")
    return {
        "schema_version": 2,
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "repository": os.environ.get("GITHUB_REPOSITORY", "local"),
        "branch": branch,
        "policy_scope": "main" if protected else "other",
        "commit": os.environ.get("GITHUB_SHA", ""),
        "run_id": os.environ.get("GITHUB_RUN_ID", ""),
        "pipeline_duration_seconds": duration,
        "decision": decision,
        "decision_code": {"PASS": 0, "WARN": 1, "FAIL": 2}[decision],
        "reasons": reasons,
        "jobs": jobs,
        "reports": report_status,
        "counts": summarize(findings),
        "series": series(findings),
        "actions": {t: {a: c[a] for a in (*ACTIONS, "EXCEPTED")}
                    for t, c in sorted(actions.items())},
        "exceptions": exceptions,
        "total_findings": len(findings),
        "findings": sorted(findings, key=lambda f: (-RANK.get(f["action"], -1),
                                                    SEVERITIES.index(f["severity"]))),
    }


def main(argv: list[str] | None = None, today: date | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--reports", type=Path, default=Path("reports"))
    parser.add_argument("--out", type=Path, default=Path("security-summary.json"))
    parser.add_argument("--policy", type=Path, default=HERE / "policy.yaml")
    parser.add_argument("--exceptions", type=Path, default=HERE / "exceptions.yaml")
    parser.add_argument("--expected", nargs="*", default=list(PARSERS)[:-1],
                        help="rapports attendus (défaut : tous sauf zap-full.json)")
    parser.add_argument("--jobs", default="{}", help="toJSON(needs) de GitHub Actions")
    parser.add_argument("--branch", default=os.environ.get("GITHUB_HEAD_REF")
                        or os.environ.get("GITHUB_REF_NAME") or "local",
                        help="branche évaluée (règles DAST main / feature)")
    parser.add_argument("--duration", type=float, help="durée du pipeline / scan, en secondes")
    parser.add_argument("--markdown", type=Path, help="fichier Markdown à compléter (Step Summary)")
    args = parser.parse_args(argv)

    policy = load_yaml(args.policy)
    exceptions = load_exceptions(load_yaml(args.exceptions), today or datetime.now(UTC).date())
    findings, report_status = collect(args.reports, args.expected)
    jobs = {name: info.get("result", "unknown") for name, info in json.loads(args.jobs).items()}

    summary = build_summary(findings, report_status, jobs, policy, exceptions, args.branch,
                            duration=args.duration)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    md = markdown(summary)
    if args.markdown:
        with args.markdown.open("a", encoding="utf-8") as fh:
            fh.write(md)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    print(md)
    return 1 if summary["decision"] == "FAIL" else 0


if __name__ == "__main__":
    sys.exit(main())
