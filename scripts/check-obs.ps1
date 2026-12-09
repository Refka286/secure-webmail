# Vérification de la phase 2 (PowerShell 7) :
#   1. toutes les cibles Prometheus sont UP ;
#   2. génère du trafic réel sur le Webmail (login OK/KO, boîte, recherche, envoi) ;
#   3. vérifie que métriques, logs (Loki) et traces (Tempo) sont bien arrivés,
#      en interrogeant Loki et Tempo à travers Grafana (donc les datasources sont testées aussi).
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\_env.ps1"
$app = 'http://localhost:8000'; $prom = 'http://localhost:9090'; $graf = 'http://localhost:3000'
$cred = [pscredential]::new($env:GF_ADMIN_USER, (ConvertTo-SecureString $env:GF_ADMIN_PASSWORD -AsPlainText -Force))
$failed = 0
function Show-Check($ok, $label) {
    if ($ok) { Write-Host "  [OK]   $label" -ForegroundColor Green }
    else { Write-Host "  [FAIL] $label" -ForegroundColor Red; $script:failed++ }
}
function Get-Csrf($html) { ([regex]'name="csrf_token" value="([^"]+)"').Match($html).Groups[1].Value }

Write-Host "1. Cibles Prometheus" -ForegroundColor Cyan
# L'état d'une cible est celui de son dernier scrape (toutes les 15 s) : juste après un
# démarrage il peut être périmé. On laisse jusqu'à 45 s aux cibles pour se stabiliser.
foreach ($i in 1..9) {
    $targets = (Invoke-RestMethod "$prom/api/v1/targets").data.activeTargets
    if (-not ($targets | Where-Object health -ne 'up')) { break }
    Start-Sleep 5
}
foreach ($t in $targets | Sort-Object { $_.labels.job }) {
    Show-Check ($t.health -eq 'up') ("{0,-18} {1}" -f $t.labels.job, $t.scrapeUrl)
}

Write-Host "2. Trafic de test sur le Webmail" -ForegroundColor Cyan
$page = Invoke-WebRequest "$app/login" -SessionVariable s
$bad = Invoke-WebRequest "$app/login" -Method Post -WebSession $s -SkipHttpErrorCheck `
    -Body @{ username = 'alice'; password = 'mauvais-mot-de-passe'; csrf_token = (Get-Csrf $page.Content) }
Show-Check ($bad.StatusCode -eq 401) "login KO -> 401"
$page = Invoke-WebRequest "$app/login" -WebSession $s
$ok = Invoke-WebRequest "$app/login" -Method Post -WebSession $s `
    -Body @{ username = 'alice'; password = $env:SEED_PASSWORD; csrf_token = (Get-Csrf $page.Content) }
Show-Check ($ok.Content -match 'Boîte de réception') "login OK -> boîte de réception"
1..5 | ForEach-Object { Invoke-WebRequest "$app/inbox" -WebSession $s | Out-Null }
Invoke-WebRequest "$app/search?q=projet" -WebSession $s | Out-Null
$compose = Invoke-WebRequest "$app/compose" -WebSession $s
$bobId = ([regex]'<option value="(\d+)"[^>]*>bob<').Match($compose.Content).Groups[1].Value
Invoke-WebRequest "$app/compose" -Method Post -WebSession $s -Body @{
    recipient = $bobId; subject = 'Test observabilité'; body = 'Message de test phase 2'
    csrf_token = (Get-Csrf $compose.Content) } | Out-Null
$rum = Invoke-WebRequest "$app/rum" -Method Post -WebSession $s -ContentType 'application/json' `
    -Headers @{ 'X-CSRFToken' = (Get-Csrf $compose.Content) } -SkipHttpErrorCheck `
    -Body '{"page":"mail.inbox","load":0.42,"ttfb":0.05,"dom":0.31}'
Show-Check ($rum.StatusCode -eq 204) "RUM accepté (204)"

Write-Host "   attente de l'ingestion (scrape 15 s, lots de spans)..." ; Start-Sleep 25

Write-Host "3. Métriques, logs, traces" -ForegroundColor Cyan
function Get-PromValue($q) {
    $r = (Invoke-RestMethod "$prom/api/v1/query" -Body @{ query = $q }).data.result
    if ($r) { [double]$r[0].value[1] } else { 0 }
}
Show-Check ((Get-PromValue 'sum(http_requests_total{job="webmail"})') -gt 0) "http_requests_total"
Show-Check ((Get-PromValue 'sum(webmail_login_attempts_total{result="failure"})') -gt 0) "webmail_login_attempts_total{result=failure}"
Show-Check ((Get-PromValue 'webmail_emails_sent_total') -gt 0) "webmail_emails_sent_total"
Show-Check ((Get-PromValue 'sum(webmail_rum_page_load_seconds_count)') -gt 0) "webmail_rum_page_load_seconds"
Show-Check ((Get-PromValue 'min(probe_success)') -eq 1) "sondes blackbox (probe_success = 1)"
Show-Check ((Get-PromValue 'count(container_memory_working_set_bytes{container_label_com_docker_compose_project="secure-webmail"})') -gt 0) "métriques cAdvisor par conteneur"

$now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
$loki = Invoke-RestMethod "$graf/api/datasources/proxy/uid/loki/loki/api/v1/query_range" -Credential $cred -Authentication Basic -AllowUnencryptedAuthentication -Body @{
    query = '{service="webmail", event="http_request"} | json | trace_id != ""'; start = "$($now - 600)000000000"; end = "$($now)000000000"; limit = 20 }
$lines = @($loki.data.result | ForEach-Object { $_.values } | ForEach-Object { $_[1] })
Show-Check ($lines.Count -gt 0) "logs JSON du Webmail dans Loki avec trace_id ($($lines.Count) lignes)"
$leak = @($loki.data.result | ForEach-Object { $_.values } | Where-Object { $_[1] -match [regex]::Escape($env:SEED_PASSWORD) })
Show-Check ($leak.Count -eq 0) "aucun mot de passe dans les logs"

$tempo = Invoke-RestMethod "$graf/api/datasources/proxy/uid/tempo/api/search" -Credential $cred -Authentication Basic -AllowUnencryptedAuthentication -Body @{
    tags = 'service.name=webmail'; limit = 20; start = $now - 600; end = $now }
Show-Check ($tempo.traces.Count -gt 0) "traces du Webmail dans Tempo ($($tempo.traces.Count) trouvées)"
if ($lines.Count -gt 0) {
    $tid = ($lines[0] | ConvertFrom-Json).trace_id
    $trace = Invoke-WebRequest "$graf/api/datasources/proxy/uid/tempo/api/traces/$tid" -Credential $cred -Authentication Basic -AllowUnencryptedAuthentication -SkipHttpErrorCheck
    Show-Check ($trace.StatusCode -eq 200) "corrélation : le trace_id d'un log ($tid) existe dans Tempo"
}

Write-Host ""
if ($failed -eq 0) { Write-Host "Phase 2 : tout est OK." -ForegroundColor Green }
else { Write-Host "Phase 2 : $failed vérification(s) en échec." -ForegroundColor Red; exit 1 }
