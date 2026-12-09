# Crée le venv Python et installe les dépendances de dev.
# Note : on appelle toujours "python -m pip" / "python -m pytest" car la stratégie
# de contrôle d'applications de Windows peut bloquer pip.exe / pytest.exe.
$ErrorActionPreference = 'Stop'
$root = Resolve-Path "$PSScriptRoot\.."
if (-not (Test-Path "$root\.venv")) { python -m venv "$root\.venv" }
& "$root\.venv\Scripts\python.exe" -m pip install --disable-pip-version-check -q -r "$root\app\requirements-dev.txt"
Write-Host "Environnement prêt : $root\.venv" -ForegroundColor Green
