# Lint (ruff) + tests (pytest avec couverture) — identique à ce que fera la CI.
$ErrorActionPreference = 'Stop'
$root = Resolve-Path "$PSScriptRoot\.."
$py = "$root\.venv\Scripts\python.exe"
Push-Location "$root\app"
try {
    & $py -m ruff check .
    if ($LASTEXITCODE -ne 0) { throw "ruff a trouvé des problèmes" }
    & $py -m pytest --cov --cov-report=term-missing
    if ($LASTEXITCODE -ne 0) { throw "des tests échouent" }
    Write-Host "Lint + tests OK" -ForegroundColor Green
} finally { Pop-Location }
