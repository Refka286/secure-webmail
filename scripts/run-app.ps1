# Construit l'image du Webmail et la lance seule sur http://localhost:8000
# (la stack complète avec l'observabilité arrive en phase 2 : scripts/up.ps1).
$ErrorActionPreference = 'Stop'
$root = Resolve-Path "$PSScriptRoot\.."
. "$PSScriptRoot\_env.ps1"
docker build -t secure-webmail:dev "$root\app"
docker rm -f webmail-dev 2>$null | Out-Null
docker run -d --name webmail-dev -p 8000:8000 `
    -e SECRET_KEY=$env:SECRET_KEY -e SEED_PASSWORD=$env:SEED_PASSWORD `
    -e SESSION_COOKIE_SECURE=$env:SESSION_COOKIE_SECURE `
    -v webmail-dev-data:/data secure-webmail:dev | Out-Null
Write-Host "Attente du healthcheck..."
foreach ($i in 1..30) {
    $status = docker inspect -f '{{.State.Health.Status}}' webmail-dev
    if ($status -eq 'healthy') { break }
    Start-Sleep 2
}
if ($status -ne 'healthy') { docker logs webmail-dev; throw "Le conteneur n'est pas healthy ($status)" }
Write-Host "Webmail prêt : http://localhost:8000  (alice / bob / admin, mot de passe = SEED_PASSWORD)" -ForegroundColor Green
Write-Host "Arrêt : docker rm -f webmail-dev"
