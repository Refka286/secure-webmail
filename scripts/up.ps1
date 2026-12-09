# Démarre la stack : Webmail + observabilité (profils compose "app" et "obs").
#   .\scripts\up.ps1            # build de l'image + démarrage
#   .\scripts\up.ps1 -NoBuild   # démarrage sans reconstruire l'image
param([switch]$NoBuild)
$ErrorActionPreference = 'Stop'
$root = Resolve-Path "$PSScriptRoot\.."
. "$PSScriptRoot\_env.ps1"   # vérifie que .env existe

$composeArgs = @('compose', '--project-directory', $root, '--profile', 'app', '--profile', 'obs', 'up', '-d')
if (-not $NoBuild) { $composeArgs += '--build' }
docker @composeArgs
if ($LASTEXITCODE -ne 0) { throw "docker compose up a échoué" }

Write-Host "Attente du Webmail (healthcheck)..."
$status = ''
foreach ($i in 1..40) {
    $status = docker inspect -f '{{.State.Health.Status}}' secure-webmail-webmail-1 2>$null
    if ($status -eq 'healthy') { break }
    Start-Sleep 2
}
if ($status -ne 'healthy') { docker compose --project-directory $root logs webmail --tail 50; throw "Webmail non healthy ($status)" }

Write-Host ""
Write-Host "Stack prête :" -ForegroundColor Green
Write-Host "  Webmail     http://localhost:8000   (alice / bob / admin, mot de passe = SEED_PASSWORD)"
Write-Host "  Grafana     http://localhost:3000   (GF_ADMIN_USER / GF_ADMIN_PASSWORD)"
Write-Host "  Prometheus  http://localhost:9090/targets"
Write-Host "  Alloy       http://localhost:12345  (graphe du pipeline de collecte)"
Write-Host "Vérification : .\scripts\check-obs.ps1"
