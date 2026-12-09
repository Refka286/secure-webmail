# Scan de sécurité LOCAL : mêmes outils et mêmes versions que le pipeline, lancés en conteneurs,
# puis security gate => .\security-reports\security-summary.json (lu par security-exporter, mode local).
#
#   .\scripts\local-scan.ps1             # scan complet (≈ 3-6 min, plus au 1er lancement : images + base Trivy)
#   .\scripts\local-scan.ps1 -SkipDast   # sans déploiement de test ni ZAP (le gate signalera le rapport manquant)
#
# Étapes : Gitleaks · Semgrep · Bandit + pip-audit · Trivy fs + SBOM · build + Trivy image ·
#          déploiement de test (docker-compose.ci.yml, projet isolé) + ZAP baseline · gate.py.
# Code de sortie : 0 si PASS/WARN, 1 si FAIL (comme le job security-gate).
param([switch]$SkipDast)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path "$PSScriptRoot\..").Path
$out = Join-Path $root 'security-reports'

# Versions = celles de .github/workflows/devsecops.yml (une seule vérité : on les relit dans le workflow).
$wf = Get-Content (Join-Path $root '.github\workflows\devsecops.yml') -Raw
function Get-WfImage($name) { ([regex]"(?m)^\s*${name}:\s*(\S+)").Match($wf).Groups[1].Value }
$GITLEAKS = Get-WfImage 'GITLEAKS_IMAGE'; $SEMGREP = Get-WfImage 'SEMGREP_IMAGE'
$TRIVY = Get-WfImage 'TRIVY_IMAGE'; $ZAP = Get-WfImage 'ZAP_IMAGE'
$PYTHON = 'python:3.14.11-slim-trixie'            # même base que l'image du Webmail
$scanProject = 'secure-webmail-scan'               # projet compose isolé de la stack de dev

function Invoke-Step($label, [scriptblock]$block) {
    Write-Host "==> $label" -ForegroundColor Cyan
    & $block
    if ($LASTEXITCODE -ne 0) { throw "$label : échec (code $LASTEXITCODE)" }
}

$start = Get-Date
if (Test-Path $out) { Remove-Item $out -Recurse -Force }
New-Item -ItemType Directory $out | Out-Null
$branch = (git -C $root rev-parse --abbrev-ref HEAD).Trim()

# Le dépôt est monté en conteneur sous Windows : git y voit un autre propriétaire
# ("dubious ownership"). safe.directory est passé par variables d'environnement, sans toucher
# à la configuration git de l'hôte.
$gitSafe = @('-e', 'GIT_CONFIG_COUNT=1', '-e', 'GIT_CONFIG_KEY_0=safe.directory', '-e', 'GIT_CONFIG_VALUE_0=*')

Invoke-Step "Gitleaks (historique complet) — $GITLEAKS" {
    docker run --rm @gitSafe -v "${root}:/repo" $GITLEAKS git /repo --config /repo/.gitleaks.toml `
        --redact --exit-code 0 --report-format sarif --report-path /repo/security-reports/gitleaks.sarif
}

Invoke-Step "Semgrep (python, flask, owasp-top-ten, secrets) — $SEMGREP" {
    docker run --rm -e HOME=/tmp -v "${root}:/src" -w /src $SEMGREP semgrep scan --metrics=off --quiet `
        --config p/python --config p/flask --config p/owasp-top-ten --config p/secrets --config security/semgrep `
        --exclude security-reports --json-output=security-reports/semgrep.json .
}

# Bandit et pip-audit : conteneur Python éphémère (cache pip dans un volume nommé).
Invoke-Step "Bandit + pip-audit — $PYTHON" {
    docker run --rm -v "${root}:/src" -w /src -v secure-webmail-pip-cache:/root/.cache/pip $PYTHON sh -c '
        set -e
        python -m pip install --disable-pip-version-check -q --root-user-action=ignore -r security/requirements-tools.txt
        python -m bandit -q -r app/webmail -f json -o security-reports/bandit.json --exit-zero
        python -m pip_audit -r app/requirements.txt --progress-spinner off --format json \
            --output security-reports/pip-audit.json || [ $? -eq 1 ]'
}

# Trivy : base de vulnérabilités dans un volume nommé (téléchargée une fois par jour au plus).
$trivy = @('run', '--rm', '-v', "${root}:/src", '-w', '/src', '-v', 'secure-webmail-trivy-cache:/cache', $TRIVY, '--cache-dir', '/cache', '-q')
Invoke-Step "Trivy fs + SBOM — $TRIVY" {
    docker @trivy fs --scanners vuln,misconfig --skip-dirs .git --skip-dirs .venv --skip-dirs security-reports `
        --format json --output security-reports/trivy-fs.json .
    if ($LASTEXITCODE -eq 0) {
        docker @trivy fs --skip-dirs .git --skip-dirs .venv --skip-dirs security-reports `
            --format cyclonedx --output security-reports/sbom-source.cdx.json .
    }
}

Invoke-Step "Build de l'image + Trivy image" {
    # Sans --pull : on réutilise l'image de base locale (la CI, elle, force --pull).
    docker build -q -t secure-webmail:ci "$root\app" | Out-Null
    if ($LASTEXITCODE -ne 0) { return }
    # Analyse de l'archive (docker save) : pas de socket Docker exposé à Trivy, comme en CI.
    docker save secure-webmail:ci -o "$out\image.tar"
    docker @trivy image --input security-reports/image.tar --scanners vuln --format json `
        --output security-reports/trivy-image.json
    Remove-Item "$out\image.tar"
}

$expected = @('gitleaks.sarif', 'semgrep.json', 'bandit.json', 'pip-audit.json', 'trivy-fs.json', 'trivy-image.json')
if (-not $SkipDast) {
    $expected += 'zap-baseline.json'
    # Secrets éphémères propres à ce scan (jamais écrits sur disque).
    $env:SECRET_KEY = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
    $env:SEED_PASSWORD = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(16))
    $env:APP_PORT = '18000'                      # n'entre pas en conflit avec la stack de dev (8000)
    $compose = @('compose', '-p', $scanProject, '-f', "$root\docker-compose.ci.yml")
    try {
        Invoke-Step "Déploiement de test (projet compose $scanProject)" { docker @compose up -d --wait --wait-timeout 90 }
        # ZAP rejoint le réseau du projet de test et attaque l'application par son nom de service.
        Invoke-Step "ZAP baseline — $ZAP" {
            docker run --rm --network "${scanProject}_default" -v "${out}:/zap/wrk:rw" $ZAP `
                zap-baseline.py -t http://webmail:8000 -I -J zap-baseline.json -r zap-baseline.html | Out-Host
            # 0/1/2 = scan terminé (rien / FAIL / WARN) ; 3 = erreur de ZAP.
            if ($LASTEXITCODE -le 2) { $global:LASTEXITCODE = 0 }
        }
    } finally {
        docker @compose down -v 2>&1 | Out-Null
        Remove-Item Env:SECRET_KEY, Env:SEED_PASSWORD, Env:APP_PORT -ErrorAction SilentlyContinue
    }
}

$duration = [int]((Get-Date) - $start).TotalSeconds
Write-Host "==> Security gate (policy.yaml + exceptions.yaml), branche $branch" -ForegroundColor Cyan
docker run --rm -v "${root}:/src" -w /src -v secure-webmail-pip-cache:/root/.cache/pip `
    -e PYTHONIOENCODING=utf-8 $PYTHON sh -c "
        python -m pip install --disable-pip-version-check -q --root-user-action=ignore -r security/requirements.txt &&
        python security/gate.py --reports security-reports --out security-reports/security-summary.json \
            --branch '$branch' --duration $duration --expected $($expected -join ' ') \
            --markdown security-reports/security-summary.md > /dev/null"
$gate = $LASTEXITCODE
$summary = Get-Content "$out\security-summary.json" -Raw | ConvertFrom-Json
$color = @{ PASS = 'Green'; WARN = 'Yellow'; FAIL = 'Red' }[$summary.decision]
Write-Host ""
Write-Host "Décision du gate : $($summary.decision)  (scan en $duration s)" -ForegroundColor $color
$summary.reasons | ForEach-Object { Write-Host "  - $_" }
Write-Host "Rapports : $out  (détail : security-summary.md)"
Write-Host "Métriques : SECURITY_EXPORTER_MODE=local dans .env, puis http://localhost:9090 -> appsec_gate_status"
exit $gate
