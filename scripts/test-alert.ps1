# Preuve de bout en bout de l'alerting : Webmail -> Prometheus -> règle -> Alertmanager -> Mailpit.
# Envoie une rafale de connexions échouées (mauvais mot de passe) : la règle LoginBruteForce
# (> 10 échecs en 2 min, pendant 30 s) se déclenche et un e-mail arrive dans Mailpit.
# Durée : ~1 à 2 min (scrape 15 s + évaluation + `for: 30s` + group_wait 10 s).
$ErrorActionPreference = 'Stop'
$app = 'http://localhost:8000'; $mailpit = 'http://localhost:8025'
function Get-Csrf($html) { ([regex]'name="csrf_token" value="([^"]+)"').Match($html).Groups[1].Value }
function Get-FiringMails {
    @((Invoke-RestMethod "$mailpit/api/v1/search?query=subject:LoginBruteForce&limit=200").messages |
        Where-Object { $_.Subject -like '*FIRING*' })
}

# E-mails déjà présents (runs précédents) : seul un NOUVEL e-mail prouve que l'alerte fonctionne.
$known = @(Get-FiringMails | ForEach-Object ID)

Write-Host "1. Rafale de 20 connexions échouées sur /login" -ForegroundColor Cyan
foreach ($i in 1..20) {
    $page = Invoke-WebRequest "$app/login" -SessionVariable s
    $r = Invoke-WebRequest "$app/login" -Method Post -WebSession $s -SkipHttpErrorCheck `
        -Body @{ username = 'alice'; password = "mauvais-$i"; csrf_token = (Get-Csrf $page.Content) }
    Write-Host -NoNewline "$($r.StatusCode) "    # 401 = refusé, 429 = rate limiting actif
}
Write-Host ""

Write-Host "2. Attente d'un nouvel e-mail LoginBruteForce dans Mailpit (max 5 min)" -ForegroundColor Cyan
# 5 min : si l'alerte précédente vient de se résoudre, Prometheus doit d'abord oublier
# les anciens échecs (fenêtre de 2 min) avant de la redéclencher.
foreach ($i in 1..60) {
    $msgs = @(Get-FiringMails | Where-Object { $_.ID -notin $known })
    if ($msgs) {
        Write-Host "[OK] E-mail reçu : $($msgs[0].Subject)" -ForegroundColor Green
        Write-Host "     Destinataire : $($msgs[0].To[0].Address)  —  $mailpit"
        exit 0
    }
    Start-Sleep 5
}
Write-Host "[FAIL] Pas d'e-mail. Vérifier http://localhost:9090/alerts et http://localhost:9093" -ForegroundColor Red
exit 1
