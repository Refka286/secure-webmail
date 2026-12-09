# Arrête la stack.
#   .\scripts\down.ps1          # arrête les conteneurs, conserve les données (volumes)
#   .\scripts\down.ps1 -Purge   # supprime aussi les volumes (base, métriques, logs, traces)
param([switch]$Purge)
$ErrorActionPreference = 'Stop'
$root = Resolve-Path "$PSScriptRoot\.."
$composeArgs = @('compose', '--project-directory', $root, '--profile', '*', 'down', '--remove-orphans')
if ($Purge) { $composeArgs += '--volumes' }
docker @composeArgs
if ($LASTEXITCODE -ne 0) { throw "docker compose down a échoué" }
Write-Host ("Stack arrêtée" + $(if ($Purge) { " et volumes supprimés." } else { " (données conservées)." })) -ForegroundColor Green
