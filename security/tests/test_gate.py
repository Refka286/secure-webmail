"""Tests du security gate : décision PASS / WARN / FAIL selon policy.yaml et exceptions.yaml.

Les tests utilisent la VRAIE politique du dépôt (security/policy.yaml) : si quelqu'un
l'assouplit, ces tests le signalent.
"""

import json
from datetime import date

import pytest
import yaml

import gate

TODAY = date(2026, 12, 9)

# Rapports « propres » (aucun résultat), au format réel de chaque outil.
CLEAN = {
    "gitleaks.sarif": {"runs": [{"results": []}]},
    "semgrep.json": {"results": []},
    "bandit.json": {"results": []},
    "pip-audit.json": {"dependencies": []},
    "trivy-fs.json": {"Results": []},
    "trivy-image.json": {"Results": []},
    "zap-baseline.json": {"site": []},
}


def trivy_image_vuln(cve="CVE-2026-0001", pkg="libfoo", fixed=""):
    return {"Results": [{"Target": "image.tar (debian 13.8)", "Vulnerabilities": [{
        "VulnerabilityID": cve, "PkgName": pkg, "InstalledVersion": "1.0",
        "FixedVersion": fixed, "Severity": "HIGH", "Title": "test"}]}]}


def zap_alert(riskcode="3"):
    return {"site": [{"@name": "http://localhost:8000", "alerts": [{
        "pluginid": "40018", "riskcode": riskcode, "name": "SQL Injection", "cweid": "89",
        "instances": [{"uri": "http://localhost:8000/search"}]}]}]}


def run_gate(tmp_path, reports=None, exceptions=None, branch="main", jobs=None, drop=()):
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir()
    for name, content in {**CLEAN, **(reports or {})}.items():
        if name not in drop:
            (reports_dir / name).write_text(json.dumps(content), encoding="utf-8")
    exc_file = tmp_path / "exceptions.yaml"
    exc_file.write_text(yaml.safe_dump({"exceptions": exceptions or []}), encoding="utf-8")
    out = tmp_path / "security-summary.json"
    argv = ["--reports", str(reports_dir), "--out", str(out), "--exceptions", str(exc_file),
            "--branch", branch, "--jobs", json.dumps(jobs or {})]
    code = gate.main(argv, today=TODAY)
    return code, json.loads(out.read_text(encoding="utf-8"))


# ------------------------------------------------------------------------------- PASS
def test_pass_when_all_reports_are_clean(tmp_path):
    code, summary = run_gate(tmp_path, jobs={"sast": {"result": "success"}})
    assert (code, summary["decision"], summary["decision_code"]) == (0, "PASS", 0)
    assert summary["reasons"] == []


def test_info_findings_do_not_change_pass(tmp_path):
    code, summary = run_gate(tmp_path, reports={"zap-baseline.json": zap_alert("1")})
    assert (code, summary["decision"]) == (0, "PASS")
    assert summary["actions"]["zap"]["INFO"] == 1


# ------------------------------------------------------------------------------- WARN
def test_warn_on_image_high_without_fix(tmp_path):
    code, summary = run_gate(tmp_path, reports={"trivy-image.json": trivy_image_vuln()})
    assert (code, summary["decision"]) == (0, "WARN")
    assert summary["findings"][0]["action"] == "WARN"


def test_dast_high_only_warns_on_feature_branch(tmp_path):
    code, summary = run_gate(tmp_path, reports={"zap-baseline.json": zap_alert("3")},
                             branch="demo/sqli")
    assert (code, summary["decision"], summary["policy_scope"]) == (0, "WARN", "other")


# ------------------------------------------------------------------------------- FAIL
def test_fail_on_image_high_with_fix(tmp_path):
    code, summary = run_gate(tmp_path,
                             reports={"trivy-image.json": trivy_image_vuln(fixed="1.1")})
    assert (code, summary["decision"], summary["decision_code"]) == (1, "FAIL", 2)


def test_dast_high_fails_on_main(tmp_path):
    code, summary = run_gate(tmp_path, reports={"zap-baseline.json": zap_alert("3")})
    assert (code, summary["decision"]) == (1, "FAIL")


def test_fail_on_any_secret(tmp_path):
    sarif = {"runs": [{"results": [{"ruleId": "aws-access-token", "message": {"text": "x"},
                                    "locations": [{"physicalLocation": {
                                        "artifactLocation": {"uri": "app/config.py"},
                                        "region": {"startLine": 3}}}]}]}]}
    code, summary = run_gate(tmp_path, reports={"gitleaks.sarif": sarif})
    assert (code, summary["decision"]) == (1, "FAIL")


def test_fail_on_sast_high(tmp_path):
    semgrep = {"results": [{"check_id": "python.sqli", "path": "app/webmail/models.py",
                            "start": {"line": 42},
                            "extra": {"severity": "ERROR", "message": "SQL injection",
                                      "metadata": {"cwe": ["CWE-89: SQL Injection"]}}}]}
    code, summary = run_gate(tmp_path, reports={"semgrep.json": semgrep})
    assert (code, summary["decision"]) == (1, "FAIL")
    assert summary["findings"][0]["cwe"] == "CWE-89"


def test_sql_injection_fails_even_if_tool_says_medium(tmp_path):
    # Bandit classe B608 (SQL formaté) en MEDIUM ; la politique escalade CWE-89 en FAIL.
    bandit = {"results": [{"test_id": "B608", "test_name": "hardcoded_sql_expressions",
                           "issue_severity": "MEDIUM", "issue_text": "SQL injection",
                           "filename": "app/webmail/models.py", "line_number": 128,
                           "issue_cwe": {"id": 89}}]}
    code, summary = run_gate(tmp_path, reports={"bandit.json": bandit})
    assert (code, summary["decision"]) == (1, "FAIL")


def test_other_medium_sast_finding_only_warns(tmp_path):
    bandit = {"results": [{"test_id": "B311", "test_name": "blacklist", "issue_severity": "MEDIUM",
                           "issue_text": "random", "filename": "x.py", "line_number": 1,
                           "issue_cwe": {"id": 330}}]}
    code, summary = run_gate(tmp_path, reports={"bandit.json": bandit})
    assert (code, summary["decision"]) == (0, "WARN")


def test_fail_when_a_report_is_missing(tmp_path):
    code, summary = run_gate(tmp_path, drop=("zap-baseline.json",))
    assert (code, summary["decision"]) == (1, "FAIL")
    assert summary["reports"]["zap-baseline.json"] == "missing"


def test_fail_when_a_job_failed(tmp_path):
    code, summary = run_gate(tmp_path, jobs={"test": {"result": "failure"}})
    assert (code, summary["decision"]) == (1, "FAIL")


# ------------------------------------------------------------------------------- exceptions
def exception(expires, **overrides):
    return {"id": "CVE-2026-0001", "tool": "trivy-image", "package": "libfoo",
            "justification": "non exploitable ici", "owner": "refka", "expires": expires,
            **overrides}


def test_active_exception_neutralizes_the_finding(tmp_path):
    code, summary = run_gate(tmp_path, reports={"trivy-image.json": trivy_image_vuln(fixed="1.1")},
                             exceptions=[exception("2027-01-31")])
    assert (code, summary["decision"]) == (0, "PASS")
    assert summary["findings"][0]["action"] == "EXCEPTED"
    assert len(summary["exceptions"]["active"]) == 1
    assert summary["series"] == []          # une vulnérabilité acceptée n'est plus « ouverte »


def test_expired_exception_is_ignored_and_reported(tmp_path):
    code, summary = run_gate(tmp_path, reports={"trivy-image.json": trivy_image_vuln(fixed="1.1")},
                             exceptions=[exception("2026-12-08")])
    assert (code, summary["decision"]) == (1, "FAIL")      # la vulnérabilité compte de nouveau
    assert summary["findings"][0]["action"] == "FAIL"
    assert [e["id"] for e in summary["exceptions"]["expired"]] == ["CVE-2026-0001"]
    assert any("expirée" in r for r in summary["reasons"])


def test_expired_exception_alone_gives_warn(tmp_path):
    code, summary = run_gate(tmp_path, exceptions=[exception("2026-01-01")])
    assert (code, summary["decision"]) == (0, "WARN")


def test_exception_valid_until_its_expiry_date_included(tmp_path):
    _, summary = run_gate(tmp_path, exceptions=[exception(TODAY.isoformat())])
    assert len(summary["exceptions"]["active"]) == 1


@pytest.mark.parametrize("broken", [
    {"owner": ""},                 # champ obligatoire vide
    {"expires": "bientôt"},        # date illisible
])
def test_invalid_exception_is_ignored_and_reported(tmp_path, broken):
    code, summary = run_gate(tmp_path, reports={"trivy-image.json": trivy_image_vuln(fixed="1.1")},
                             exceptions=[{**exception("2027-01-31"), **broken}])
    assert (code, summary["decision"]) == (1, "FAIL")
    assert len(summary["exceptions"]["invalid"]) == 1


def test_exception_scope_is_restricted_to_the_package(tmp_path):
    _, summary = run_gate(tmp_path,
                          reports={"trivy-image.json": trivy_image_vuln(fixed="1.1", pkg="libbar")},
                          exceptions=[exception("2027-01-31")])
    assert summary["decision"] == "FAIL"


# ------------------------------------------------------------------------------- sorties
def test_markdown_summary_is_written(tmp_path):
    md = tmp_path / "step-summary.md"
    reports_dir = tmp_path / "r"
    reports_dir.mkdir()
    for name, content in CLEAN.items():
        (reports_dir / name).write_text(json.dumps(content), encoding="utf-8")
    gate.main(["--reports", str(reports_dir), "--out", str(tmp_path / "s.json"),
               "--markdown", str(md), "--branch", "main"], today=TODAY)
    text = md.read_text(encoding="utf-8")
    assert "Security gate" in text and "PASS" in text
