# Vulnérabilités HIGH de l'image sans correctif (suivies en WARN)

Image : `secure-webmail` — base `python:3.14.11-slim-trixie` (Debian 13.8), Trivy 0.77.0.
Analyse du 2026-12-09.

## Réduction à la source (phase 4)

| | Avant | Après |
|---|---:|---:|
| HIGH avec correctif disponible | **1** | **0** |
| HIGH sans correctif | 47 | 47 |
| MEDIUM / LOW avec correctif | 1 / 3 | 0 / 0 |
| Taille de l'image | 274 Mo | 258 Mo |

- **La HIGH corrigeable** est CVE-2025-47273 (*path traversal* dans `setuptools` 70.3.0, corrigée en 78.1.1). Elle ne venait pas de nos dépendances : `pip` 26.3, qui est la dernière version, embarque une copie de `setuptools` 70.3.0 (déclarée dans `pip/_vendor/bom.cdx.json`, que Trivy lit). `pip` ne sert à rien à l'exécution : il est désinstallé du venv dans l'étape `builder` et du Python système dans l'image finale.
- **Le `apt-get upgrade` au build** applique les correctifs Debian publiés après la construction de l'image de base. Aujourd'hui, il ne corrige que des LOW (`passwd`, `login.defs`), mais toute nouvelle correction sera prise automatiquement à chaque build du pipeline.
- **L'image de base** `python:3.14.11-slim-trixie` est déjà la plus récente. Aucune version plus récente n'est disponible.

## Les 47 HIGH restantes : 11 CVE, toutes sans correctif Debian

Une même CVE est comptée une fois **par paquet binaire** : par exemple, 4 CVE util-linux × 9 paquets = 36 lignes.

| CVE | Paquets | Statut Debian | Exposition dans notre conteneur |
|---|---|---|---|
| CVE-2026-76642, -78408, -78409, -78410 | util-linux (`mount`, `libmount1`, `libblkid1`, `login`, `bsdutils`…) — 9 paquets | affected | Faible. Les failles concernent `mount` / `nsenter`, des binaires privilégiés que l'application n'appelle jamais. Le conteneur tourne en uid 10001, avec `cap_drop: ALL` et `no-new-privileges` : aucun montage n'est possible. |
| CVE-2025-69720 | ncurses (4 paquets) | affected | Faible. Ncurses n'est utilisé que par des outils interactifs ; aucun terminal n'est ouvert dans le conteneur. |
| CVE-2026-16742 | systemd (`libsystemd0`, `libudev1`) | affected | Nulle. La faille touche `systemd-homed`, qui n'est pas présent : pas de systemd dans un conteneur. |
| CVE-2026-54369 | `libacl1` | affected | Faible. Elle suppose des opérations ACL sur des liens symboliques contrôlés par l'attaquant. FS racine en lecture seule. |
| CVE-2026-119373, -119374 | `libsqlite3-0` (FTS5) | affected | Faible. **SQLite est utilisé par l'application**, mais sans index FTS5 : la recherche se fait en `LIKE`, avec des requêtes paramétrées. |
| CVE-2026-119379 | `libsqlite3-0` (session changesets) | affected | Nulle. L'extension *session* de SQLite n'est pas utilisée. |
| CVE-2026-9538 | `perl-base` (Archive::Tar) | fix_deferred | Nulle. Aucun code Perl n'est exécuté et aucune archive n'est traitée. |

## Traitement

- **Politique** (`policy.yaml`, catégorie `image`) : une HIGH **sans** correctif donne **WARN**. Le pipeline reste vert, mais la vulnérabilité reste visible dans le Step Summary, dans Grafana (`appsec_findings{tool="trivy-image",severity="HIGH"}`) et dans l'onglet Security de GitHub. Une HIGH **avec** correctif donne **FAIL**.
- **Pas d'exception** dans `exceptions.yaml` : ces CVE ne sont pas « acceptées ». Elles sont suivies et disparaîtront au prochain build qui suit la publication du correctif Debian, grâce à l'`apt-get upgrade`.
- **Amélioration possible**, non retenue pour garder le projet simple : passer à une image *distroless* ou *chiseled*. Elle ne contient ni util-linux, ni ncurses, ni perl, ce qui ferait disparaître ces CVE, mais elle n'a pas de shell, ce qui complique le débogage et la démonstration.
