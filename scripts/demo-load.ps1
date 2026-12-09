# Démo de charge : k6 (montée à 60 utilisateurs virtuels, ~3 min 30) contre le Webmail.
# À observer pendant le test dans Grafana, dashboard « Performance & expérience » :
#   CPU / mémoire du conteneur webmail, requêtes/s, latences p50/p95/p99, Apdex, erreurs.
# Si la p95 dépasse 500 ms pendant 2 min, l'alerte HighLatencyP95 part vers Mailpit.
#
#   .\scripts\demo-load.ps1
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path "$PSScriptRoot\..").Path
. "$PSScriptRoot\_env.ps1"

$status = docker inspect -f '{{.State.Health.Status}}' secure-webmail-webmail-1 2>$null
if ($status -ne 'healthy') { throw "Le Webmail ne tourne pas (état : '$status'). Lancez d'abord .\scripts\up.ps1" }

Write-Host "Dashboard à ouvrir pendant le test :" -ForegroundColor Cyan
Write-Host "  http://localhost:3000/d/webmail-performance   (rafraîchi toutes les 10 s)"
Write-Host "  http://localhost:8025                         (Mailpit : e-mails d'alerte)"
Write-Host ""
Write-Host "Lancement de k6 (load/k6/load.js)..." -ForegroundColor Cyan
docker compose --project-directory $root --profile load run --rm k6
$code = $LASTEXITCODE
Write-Host ""
switch ($code) {
    0 { Write-Host "Seuils k6 respectés (erreurs < 1 %, p95 < 500 ms)." -ForegroundColor Green }
    99 { Write-Host "Seuils k6 dépassés : la charge a dégradé le service (voir le dashboard et Mailpit)." -ForegroundColor Yellow }
    default { throw "k6 a échoué (code $code)" }
}
