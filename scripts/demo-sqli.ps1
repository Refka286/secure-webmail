# Démo 1 — scénario du cahier des charges :
#   vulnérabilité -> commit -> pipeline -> SAST (Semgrep + Bandit) -> classification (policy.yaml)
#   -> rapport (Step Summary, onglet Security) + blocage (security-gate rouge => PR non mergeable).
#
#   .\scripts\demo-sqli.ps1           # crée demo/sqli, pousse, ouvre la PR, suit le pipeline
#   .\scripts\demo-sqli.ps1 -Force    # recrée la branche si elle existe déjà (démo rejouable)
#
# Le code de main n'est jamais modifié : tout se passe sur la branche demo/sqli.
param([switch]$Force)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path "$PSScriptRoot\..").Path
$branch = 'demo/sqli'
Push-Location $root
try {
    if (git status --porcelain --untracked-files=no) { throw "Arbre de travail non propre : committez ou remisez vos modifications." }
    $initial = (git rev-parse --abbrev-ref HEAD).Trim()
    git fetch -q origin main

    if (git ls-remote --heads origin $branch) {
        if (-not $Force) { throw "La branche $branch existe déjà sur GitHub. Relancez avec -Force pour la recréer." }
        $old = gh pr list --head $branch --state open --json number --jq '.[].number'
        if ($old) { gh pr close $old --comment "Démo rejouée : PR remplacée." | Out-Null }
        git push -q origin --delete $branch
    }
    if (git branch --list $branch) { git branch -q -D $branch }

    Write-Host "1. Branche $branch depuis origin/main + injection SQL dans la recherche" -ForegroundColor Cyan
    git switch -q -c $branch origin/main
    python scripts/demo/inject_sqli.py app/webmail/models.py
    git --no-pager diff --stat
    git commit -q -am "feat(search): build search query with an f-string (demo: SQL injection)"

    Write-Host "2. Push + ouverture de la PR vers main" -ForegroundColor Cyan
    git push -q -u origin $branch
    $body = @"
**Démo 1 — injection SQL volontaire (CWE-89)** dans ``search_emails`` (``app/webmail/models.py``) :
la requête paramétrée est remplacée par une f-string contenant l'entrée utilisateur.

Attendu : Semgrep (règle ``sql-execute-formatted-query``) et Bandit (B608) détectent la faille,
``security/gate.py`` la classe **FAIL** (policy.yaml : SAST HIGH + escalade CWE-89),
le job ``security-gate`` est rouge et la protection de branche empêche le merge.

⚠️ Ne pas merger.
"@
    $prUrl = gh pr create --base main --head $branch --title "Démo 1 : injection SQL dans la recherche (ne pas merger)" --body $body
    Write-Host "   PR : $prUrl" -ForegroundColor Yellow

    Write-Host "3. Suivi du pipeline devsecops (~4 min)" -ForegroundColor Cyan
    $sha = (git rev-parse HEAD).Trim()
    $runId = $null
    foreach ($i in 1..30) {
        $runId = gh run list --workflow devsecops.yml --commit $sha --event pull_request --json databaseId --jq '.[0].databaseId'
        if ($runId) { break }
        Start-Sleep 5
    }
    if (-not $runId) { throw "Run introuvable pour $sha" }
    gh run watch $runId --interval 15 | Out-Null
    $jobs = gh run view $runId --json jobs --jq '.jobs[] | "\(.name)\t\(.conclusion)"'
    $jobs | ForEach-Object { Write-Host "   $_" }

    Write-Host ""
    Write-Host "Résultat :" -ForegroundColor Cyan
    Write-Host "   PR (bloquée)   : $prUrl"
    Write-Host "   Run            : $(gh run view $runId --json url --jq .url)"
    Write-Host "   Step Summary   : onglet Summary du run (décision du gate et vulnérabilités FAIL)"
} finally {
    if ($initial -and (git rev-parse --abbrev-ref HEAD).Trim() -ne $initial) { git switch -q $initial }
    Pop-Location
}
