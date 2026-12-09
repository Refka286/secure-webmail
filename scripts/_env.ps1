# Charge les variables du fichier .env (racine du projet) dans la session courante.
# Usage interne : . "$PSScriptRoot\_env.ps1"
$envFile = Join-Path $PSScriptRoot '..\.env'
if (-not (Test-Path $envFile)) {
    throw ".env introuvable. Lancez d'abord : Copy-Item .env.example .env  (puis remplissez-le)"
}
Get-Content $envFile | Where-Object { $_ -match '^\s*[A-Za-z_][A-Za-z0-9_]*=' } | ForEach-Object {
    $name, $value = $_ -split '=', 2
    Set-Item -Path "Env:$($name.Trim())" -Value $value.Trim()
}
