# Secure Webmail — plateforme DevSecOps + observabilité

Projet de **Polytechnique Sousse** (modules Application Security et Monitoring de l'expérience et supervision des performances).

Ce projet est **une seule plateforme**. Elle sécurise un Webmail Flask tout au long de son cycle de vie, avec une chaîne CI/CD qui bloque selon la criticité des vulnérabilités. Elle le supervise aussi en exécution (métriques, logs, traces, expérience utilisateur, alertes).

Le lien entre les deux : **les résultats de sécurité du pipeline deviennent des métriques Prometheus** (`security-exporter`). Grafana les affiche, et elles déclenchent des alertes comme n'importe quel incident de production.

## Architecture

```mermaid
flowchart LR
    dev([Développeur]) -->|commit / push / PR| gh[(GitHub<br/>dépôt)]

    subgraph CI["GitHub Actions — devsecops.yml"]
        direction TB
        sec[secrets<br/>Gitleaks] --> build
        sast[SAST<br/>Semgrep + Bandit] --> build
        sca[SCA<br/>pip-audit + Trivy fs + SBOM] --> build
        test[tests<br/>ruff + pytest] --> build
        build[build image<br/>+ Trivy image] --> dast[déploiement de test<br/>+ ZAP baseline]
        dast --> gate{{security-gate<br/>gate.py + policy.yaml<br/>+ exceptions.yaml}}
    end

    gh --> CI
    gate -->|PASS / WARN / FAIL<br/>bloque le merge| gh
    gate -->|SARIF| secTab[Onglet Security GitHub]
    gate -->|artefact<br/>security-summary.json| exp

    subgraph RUN["Docker Compose local (~4 Go)"]
        direction TB
        app[Webmail Flask<br/>Gunicorn + SQLite]
        exp[security-exporter<br/>appsec_*]
        prom[(Prometheus<br/>règles + Apdex)]
        am[Alertmanager] --> mp[Mailpit<br/>e-mails]
        alloy[Grafana Alloy] --> loki[(Loki<br/>logs)]
        alloy --> tempo[(Tempo<br/>traces)]
        graf[Grafana<br/>dashboards en code]
        cad[cAdvisor + node-exporter<br/>+ blackbox] --> prom
        k6[k6<br/>charge] -->|HTTP| app
        k6 -->|remote write| prom
    end

    app -->|/metrics| prom
    app -->|logs JSON + traces OTLP| alloy
    exp --> prom
    prom -->|alertes| am
    prom --> graf
    loki --> graf
    tempo --> graf
```

Tous les jobs alimentent le `security-gate`, même en cas d'échec : un job rouge donne FAIL.

| Bloc du cahier des charges | Implémentation |
|---|---|
| 1. Développement et gestion du code | GitHub + `.github/workflows/devsecops.yml` (SAST, SCA, secrets, tests, conteneurisation, déploiement de test, DAST) |
| 2. Webmail en production de test | `app/` (Flask) instrumenté : métriques Prometheus, logs JSON, traces OpenTelemetry, RUM |
| 3. Analyse, visualisation, alerting | Prometheus (règles), Grafana (dashboards en code), Alertmanager → Mailpit, `security-exporter` |

## Démarrage rapide

Prérequis : Windows et PowerShell 7, Docker Desktop (WSL2), Git, `gh`, Python 3.14.

```powershell
Copy-Item .env.example .env       # puis remplir SECRET_KEY, SEED_PASSWORD, GF_ADMIN_PASSWORD
.\scripts\dev-setup.ps1           # venv + dépendances de dev
.\scripts\test.ps1                # ruff + pytest (comme la CI)
.\scripts\up.ps1                  # Webmail + stack d'observabilité (profils app + obs)
.\scripts\check-obs.ps1           # vérifie cibles Prometheus, métriques, logs, traces
```

| Service | URL | Identifiants |
|---|---|---|
| Webmail | http://localhost:8000 | `alice` / `bob` / `admin`, mot de passe = `SEED_PASSWORD` |
| Grafana | http://localhost:3000 | `GF_ADMIN_USER` / `GF_ADMIN_PASSWORD` |
| Dashboard Sécurité DevSecOps | http://localhost:3000/d/webmail-security | |
| Dashboard Performance & expérience | http://localhost:3000/d/webmail-performance | |
| Prometheus (cibles, alertes) | http://localhost:9090/targets · http://localhost:9090/alerts | |
| Alertmanager | http://localhost:9093 | |
| Mailpit (e-mails d'alerte) | http://localhost:8025 | |
| Pipeline | https://github.com/Refka286/secure-webmail/actions | |

Tous les ports sont publiés sur `127.0.0.1` uniquement. Arrêt : `.\scripts\down.ps1`.

### security-exporter : deux modes (`SECURITY_EXPORTER_MODE` dans `.env`)

- **`local`** (défaut, hors ligne). `.\scripts\local-scan.ps1 -SkipDast` lance les mêmes scanners que la CI en conteneurs et écrit `security-reports/security-summary.json`, que l'exporter lit.
- **`github`**. L'exporter lit l'artefact `security-summary` du dernier run de `devsecops.yml` sur `main`. Il lui faut un **token fine-grained en lecture seule** :
  1. GitHub → *Settings* → *Developer settings* → *Personal access tokens* → **Fine-grained tokens** → *Generate new token*.
  2. Remplir les champs :
     - *Expiration* : 30 jours ;
     - *Repository access* : **Only select repositories** → `secure-webmail` ;
     - *Repository permissions* : **Actions : Read-only** et rien d'autre (*Metadata : Read-only* est ajoutée d'office).
  3. Coller la valeur dans `.env`, sur la ligne `GITHUB_TOKEN=`, sans guillemets. Mettre aussi `SECURITY_EXPORTER_MODE=github` et `GITHUB_REPOSITORY=Refka286/secure-webmail`. Le fichier `.env` est ignoré par git.
  4. Relancer l'exporter : `docker compose --profile obs up -d security-exporter`.

  Le token n'est jamais loggé ni exposé dans les métriques. Il n'est pas renvoyé lors de la redirection vers le stockage des artefacts.

## Scénario de démonstration (cahier des charges, pas à pas)

| # | Étape du cahier des charges | Ce qu'on fait / ce qu'on montre |
|---|---|---|
| 1-2 | Introduire une vulnérabilité, commit | `.\scripts\demo-sqli.ps1 -Force` crée la branche `demo/sqli`. La recherche y passe d'une requête paramétrée à une **f-string** (injection SQL, CWE-89). Le script committe, pousse et ouvre une PR vers `main`. |
| 3 | Déclencher la pipeline | Le push et la PR déclenchent `devsecops.yml` (onglet *Actions*). |
| 4-5 | SAST, détection et classification | **Semgrep** (règle maison `security/semgrep/sql-injection.yml`, HIGH) et **Bandit** (B608) détectent `models.py:128`. `ruff` (S608) fait aussi échouer les tests. |
| 6 | Rapport et politique de blocage | `gate.py` applique `policy.yaml` : SAST HIGH = FAIL, et toute injection (CWE-89) est escaladée en FAIL. Le **Step Summary** du run affiche le tableau, les SARIF sont dans l'onglet *Security*. Le job `security-gate` est **rouge**, et la protection de branche **empêche le merge** de la PR. |
| 7-8 | Déploiement de test et DAST | Sur `main` (code sain), le job `deploy-test + dast` lance l'image scannée avec `docker-compose.ci.yml`, attend `/healthz`, puis exécute **OWASP ZAP baseline**. Une alerte High y donne FAIL sur `main`, WARN sur une branche. |
| 9 | Déployer et générer une charge | `.\scripts\up.ps1`, puis `.\scripts\demo-load.ps1` (k6, montée à 60 VU, seuils p95 < 500 ms et erreurs < 1 %). |
| 10 | Observer CPU, RAM et temps de réponse dans Grafana | Dashboard **Performance & expérience** : CPU/RAM par conteneur, req/s, p50/p95/p99, Apdex, erreurs, sondes. Si la p95 dépasse 500 ms, `HighLatencyP95` envoie un e-mail dans Mailpit. |
| + | Alerte de bout en bout | `.\scripts\test-alert.ps1` lance une rafale de logins échoués : `LoginBruteForce` part dans Alertmanager, puis arrive en e-mail dans Mailpit. Le rate limiting est visible (429). |
| + | Sécurité dans Grafana | Dashboard **Sécurité DevSecOps** : statut du gate, vulnérabilités par outil et sévérité, exceptions, âge du scan, logins échoués. |

Exemple réel : la PR de démonstration #1 est bloquée par le gate (https://github.com/Refka286/secure-webmail/pull/1).

## Politique de sécurité

`security/policy.yaml`, commentée :

| Catégorie | CRITICAL | HIGH | MEDIUM | LOW |
|---|---|---|---|---|
| Secrets (Gitleaks) | FAIL | FAIL | FAIL | FAIL |
| SAST (Semgrep, Bandit) | FAIL | FAIL | WARN (FAIL si CWE d'injection) | INFO |
| SCA (pip-audit, Trivy fs) et image (Trivy image) | FAIL | FAIL si correctif disponible, sinon WARN | WARN (SCA) / INFO (image) | INFO |
| DAST (ZAP) | FAIL sur `main`, WARN ailleurs | FAIL sur `main`, WARN ailleurs | WARN | INFO |

D'autres situations comptent aussi :
- un job en échec ou un rapport absent donne **FAIL** (un contrôle non exécuté n'est pas un contrôle réussi) ;
- une exception expirée ou invalide est **ignorée et signalée** (WARN).

Exceptions (`security/exceptions.yaml`) : champs obligatoires `id`, `justification`, `owner`, `expires`. Les tests `security/tests/test_gate.py` couvrent PASS, WARN, FAIL, exception active, expirée et invalide, ainsi que l'escalade CWE.

Les 47 HIGH Debian de l'image **sans correctif** restent en WARN. Elles sont documentées dans `security/image-vulnerabilities.md`. La seule HIGH corrigeable venait de `pip` (setuptools embarqué) : pip a été retiré de l'image d'exécution.

**Protection de branche** : sur `main`, une PR est obligatoire et le statut `security-gate` doit être vert pour merger.

## Justification des choix

| Besoin | Choix | Alternatives écartées | Pourquoi |
|---|---|---|---|
| Application cible | Webmail **Flask** + SQLite + Gunicorn, développé pour le projet | Roundcube, SnappyMail | Code maîtrisé : on peut l'instrumenter et y injecter une faille de façon reproductible pour la démo SAST. Léger (< 256 Mo). |
| CI/CD | **GitHub Actions** | GitLab CI, Jenkins | Runners hébergés gratuits, onglet *Security* (SARIF) et protection de branche intégrés, rien à héberger. |
| Secrets | **Gitleaks** (conteneur), tout l'historique | TruffleHog, action payante | Libre, rapide, sortie SARIF, `--redact` (la valeur n'apparaît jamais). |
| SAST | **Semgrep** + **Bandit** + règle maison | SonarQube, CodeQL | Deux moteurs complémentaires (motifs multi-langages + spécialiste Python). Pas de serveur à maintenir. La règle maison couvre un angle mort démontré. |
| SCA | **pip-audit** + **Trivy fs** + SBOM CycloneDX | Snyk, Dependabot seul | Base OSV/PyPA et base Trivy (score CVSS). Libres, exécutables hors ligne. |
| Image | **Trivy image** sur l'archive `docker save` | Grype, Docker Scout | On scanne exactement l'artefact déployé, sans exposer le socket Docker. |
| DAST | **OWASP ZAP** baseline (+ full hebdomadaire) | Burp, Nikto | Standard libre, rapport JSON exploitable par le gate. |
| Décision | `gate.py` + `policy.yaml` maison | Seuils propres à chaque outil | Une politique unique, lisible, testée, avec exceptions datées. Indépendante des outils. |
| Métriques | **Prometheus**, node-exporter, cAdvisor, blackbox | Zabbix, InfluxDB | Modèle *pull*, PromQL (Apdex, percentiles), standard de fait avec Grafana et Alertmanager. |
| Logs | **Loki** + **Grafana Alloy** | ELK, Promtail (déprécié) | Très léger en RAM (pas d'indexation plein texte). Alloy collecte à la fois logs et traces. |
| Traces | **OpenTelemetry** → Alloy → **Tempo** | Jaeger, Zipkin | Standard ouvert. Corrélation `trace_id` entre logs et traces dans Grafana. |
| Visualisation | **Grafana** provisionné en code | Kibana | Une seule UI pour métriques, logs et traces. Dashboards versionnés dans git. |
| Alerting | **Alertmanager** → **Mailpit** | Grafana Alerting, vrai SMTP | Routage par sévérité, regroupement, inhibition. Mailpit capture les e-mails sans rien envoyer. |
| Charge | **k6** (seuils + remote write) | JMeter, Locust | Script JS versionné, seuils = SLO, métriques directement dans Prometheus. |
| Pont AppSec → Observabilité | **security-exporter** (`prometheus_client`) | Plugin Grafana GitHub | Les résultats de sécurité deviennent des métriques comme les autres, donc alertables. |

## Correspondance besoins fonctionnels → implémentation

| # | Besoin du cahier des charges | Implémentation |
|---|---|---|
| 1 | Intégration avec le dépôt de code source | `devsecops.yml` déclenché sur `push` (toutes branches), `pull_request` vers `main` et `workflow_dispatch`. Concurrency par branche, permissions minimales, actions épinglées par SHA. |
| 2 | SAST | Job `sast` : Semgrep (`p/python`, `p/flask`, `p/owasp-top-ten`, `p/secrets` + `security/semgrep/`), Bandit, ruff (règles S). SARIF envoyés vers GitHub Security. |
| 3 | SCA | Job `sca` : pip-audit, Trivy fs (vulnérabilités + misconfigurations du Dockerfile), SBOM CycloneDX. Plus Trivy image dans le job `build`. |
| 4 | Secret Scanning | Job `secrets` : Gitleaks sur tout l'historique (`fetch-depth: 0`), `.gitleaks.toml`. |
| 5 | DAST | Job `deploy-test + dast` : `docker-compose.ci.yml` puis ZAP baseline. `dast-full.yml` : ZAP full scan manuel et hebdomadaire. |
| 6 | Gestion des vulnérabilités et des risques | `gate.py` normalise 7 formats de rapport (outil, règle, sévérité, fichier, ligne, CWE, correctif). Exceptions datées. Registre `image-vulnerabilities.md`. Artefacts conservés 14 jours. |
| 7 | Règles de décision automatiques | `policy.yaml` donne PASS, WARN ou FAIL et un code de sortie. Le job `security-gate` est exigé par la protection de branche. |
| 8 | Supervision de l'infrastructure | node-exporter (hôte), cAdvisor (CPU/RAM par conteneur), `mem_limit` sur chaque service. |
| 9 | Monitoring applicatif | `/metrics` (requêtes, latences, logins, mails, sessions), RUM navigateur (`rum.js`), sondes blackbox, Apdex (T = 0,3 s), traces OpenTelemetry. |
| 10 | Centralisation et analyse des logs | Logs JSON (sans mot de passe ni contenu de mail) collectés par Alloy vers Loki, lien `trace_id` vers Tempo. |
| 11 | Tableaux de bord | Grafana provisionné : **Sécurité DevSecOps** et **Performance & expérience** (disponibilité, Apdex, latences, erreurs, CPU/RAM, sondes, RUM). |
| 12 | Alerting et gestion des incidents | Règles `WebmailDown`, `HighLatencyP95`, `LoginBruteForce`, `SecurityGateFailed`. Alertmanager route par sévérité, regroupe et inhibe la latence quand le Webmail est en panne, puis envoie un e-mail dans Mailpit. |

## Arborescence

```
app/                      Webmail Flask (+ tests pytest, Dockerfile multi-stage non-root)
security/                 policy.yaml, exceptions.yaml, gate.py (+ tests), semgrep/, image-vulnerabilities.md
security-exporter/        pont sécurité -> Prometheus (modes local / github, + tests)
observability/            prometheus (règles), alertmanager, grafana (datasources + dashboards), loki, tempo, alloy, blackbox
load/k6/                  load.js (test de charge avec seuils)
scripts/                  up, down, check-obs, local-scan, test-alert, demo-sqli, demo-load (.ps1)
.github/workflows/        devsecops.yml (pipeline), dast-full.yml (ZAP full scan)
docker-compose.yml        stack complète (profils app, obs, load)
docker-compose.ci.yml     application seule pour le DAST
```

## Limites et améliorations possibles

- **Gunicorn** tourne avec 1 worker et des threads, ce qui garde des métriques cohérentes sans Redis. Pour passer à l'échelle : multiprocess Prometheus et stockage Redis pour le rate limiting.
- **Images Debian** : les CVE sans correctif restent visibles. Une image *distroless* les supprimerait, au prix du débogage.
- **DAST** : le scan est passif et non authentifié (baseline). Le full scan est hebdomadaire.
- **Périmètre** : volontairement réduit à 2 dashboards et 4 alertes. Les autres alertes prévues (erreurs, Apdex, anomalie de latence, CPU/RAM) peuvent s'appuyer sur les recording rules déjà en place.
