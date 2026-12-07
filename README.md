# secscan

> Outil d'audit de sécurité **passif** pour applications web — MVP 0.1

[![Python](https://img.shields.io/badge/python-3.12+-blue.svg)](https://python.org)
[![License](https://img.shields.io/badge/license-Apache--2.0%20WITH%20Commons--Clause--1.0-orange.svg)](LICENSE)
[![Status](https://img.shields.io/badge/status-alpha-yellow.svg)]()

## 🎯 Objectif

`secscan` est un outil **défensif** d'audit pour les applications que **vous possédez** ou que vous êtes **autorisé par écrit à tester**.

Il collecte des preuves passives (RDAP, DNS, HTTP, TLS), applique des règles de sévérité **déterministes**, et génère un rapport **en français à deux lecteurs** :
- **Partie Client** : résumé sans jargon (risque, conséquence, priorité, décision)
- **Partie Développeur** : constats techniques (preuve, correction, vérification)

L'analyse IA (Gemini) est **optionnelle**, **désactivée par défaut**, et ne fait qu'**interpréter** les preuves existantes — elle ne crée pas de constats, ne change pas la sévérité.

---

## 🔒 Sécurité (Phase 2 implémentée)

| Protection | Implémentation |
|------------|----------------|
| **Anti-SSRF** | Validation stricte : bloc loopback, privé RFC1918, link-local, métadonnées cloud (IPv4 + IPv6) |
| **Anti DNS Rebinding** | Résolution DNS + validation de TOUTES les IPs résolues avant connexion |
| **Validation redirections** | Chaque URL de redirection validée comme cible normale, détection boucles, limite max |
| **Rate Limiting** | Token Bucket par hôte:port, burst configurable |
| **Masquage données** | Cookies, tokens, clés, emails, IPs privées masqués **avant** écriture/envoi IA |
| **Permissions fichiers** | Rapports en `0o600` (lecture propriétaire seulement) |
| **Aucune exploitation** | Pas de force brute, DoS, contournement |

> ⚠️ **Note** : Même en passif, les requêtes HTTP/TLS touchent la cible. Assurez-vous d'en avoir l'autorisation.

---

## ⚡ Installation

```bash
# Prérequis : Python 3.12+, uv
git clone https://github.com/votre-org/secscan.git
cd secscan

# Installer les dépendances (avec empreintes vérifiées)
uv sync --frozen

# Copier la config d'exemple
cp .env.example .env
# Éditer .env pour ajouter GEMINI_API_KEY si vous voulez --ai
```

---

## 🚀 Utilisation

### Scan passif (défaut, recommandé)

```bash
# Via le point d'entrée installé
secscan scan https://example.com

# Ou directement (compatibilité)
python analyse.py https://example.com
```

### Options principales

| Option | Description |
|--------|-------------|
| `--ai` | Activer l'analyse IA (Gemini) — **avertissement affiché** |
| `--no-ai` | Désactiver l'IA (défaut) |
| `-o, --output` | Répertoire de sortie des rapports |
| `-t, --timeout` | Timeout global (défaut: 120s) |
| `-c, --concurrency` | Concurrence max collecteurs (défaut: 5) |
| `-r, --rate-limit` | Limite débit req/s (défaut: 10) |
| `-v, --verbose` | Logs détaillés |

### Tests actifs (version future, nécessite autorisation)

```bash
# 1. Créer scope.yaml
secscan init-scope https://example.com -o scope.yaml

# 2. Éditer scope.yaml : allow_active: true, dns_txt_token: "votre-jeton"
# 3. Ajouter l'enregistrement DNS TXT : _secscan-challenge.example.com TXT "votre-jeton"

# 4. Lancer avec --scope (version future)
secscan scan https://example.com --scope scope.yaml --active
```

### Vérifier les outils

```bash
secscan tools-check
```

---

## 📋 Exemple de rapport

### Console (résumé Client)

```
============================================================
secscan v0.1 - Rapport d'audit pour example.com
============================================================
Schéma: 0.1.0 | Généré: 2026-12-04 10:30 UTC
Statut: TERMINÉ

CONSTATS PAR SÉVÉRITÉ :
  Critique:   0
  Élevé:      1
  Moyen:      3
  Faible:     2
  Info:       4
  ─────────────────
  Total:      10

SÉVÉRITÉ MAXIMALE: ÉLEVÉ

IA: Désactivée (utilisez --ai pour l'activer)
============================================================
```

### Fichiers générés

- `reports/secscan_example.com_20261204_103000.json` — Données brutes structurées (`analysis.json`)
- `reports/secscan_example.com_20261204_103000.md` — Rapport Markdown complet (Client + Développeur)

---

## 🏗️ Architecture (Clean Architecture)

```
src/secscan/
├── domain/           # Modèles purs (Target, Evidence, Finding, ScanResult, règles)
├── application/      # Cas d'usage + interfaces (Scanner, AIProvider, ReportWriter, ResultStore)
├── infrastructure/   # Adaptateurs concrets (RDAP, DNS, HTTP, TLS, Gemini, Markdown, Fichiers, Sécurité)
└── presentation/     # CLI Typer (assemblage unique des dépendances)
```

**Règle** : `domain → application → infrastructure → presentation` (pas de cycles)

Nouveau dans Phase 2 : `infrastructure/security/` (TargetValidator, RateLimiter, RedirectValidator, EnhancedMasking)

---

## 🧪 Vérifications

```bash
uv run mypy src/
uv run ruff check src/
```

---

## 📦 Dépendances principales (MVP 0.1)

| Paquet | Usage | Version |
|--------|-------|---------|
| `typer` | CLI | ≥0.12,<0.13 |
| `pydantic` | Modèles, validation | ≥2.8,<3.0 |
| `pydantic-settings` | Configuration | ≥2.3,<3.0 |
| `httpx` | Client HTTP async | ≥0.27,<0.28 |
| `dnspython` | Résolution DNS | ≥2.6,<3.0 |
| `cryptography` | Analyse TLS/X.509 | ≥42,<43 |
| `jinja2` | Templates rapport | ≥3.1,<4.0 |
| `structlog` | Logging structuré | ≥24.1,<25.0 |
| `google-genai` | SDK Gemini officiel | ≥1.0,<2.0 |

**Exclus du MVP** : `LiteLLM` (compromis mars 2026), `Trivy` (compromis mars 2026), base de données, interface web.

---

## 📄 Licence

**Source-available** — Apache-2.0 WITH Commons-Clause-1.0

Voir [LICENSE](LICENSE) et [NOTICE](NOTICE).

> Ce n'est **pas** une licence Open Source au sens OSI (Commons Clause restreint l'usage commercial SaaS).
> Usage interne, audit personnel, contribution acceptés. Contactez-nous pour usage commercial.

---

## 🤝 Contribution

Voir [CONTRIBUTING.md](CONTRIBUTING.md).

1. Fork → branche → PR
2. Vérifications statiques (`mypy`, `ruff`) réussies
4. Pas de code factice, pas de fonction vide

---

## 📋 CHANGELOG

Voir [CHANGELOG.md](CHANGELOG.md).

---

## ⚠️ Limitations connues (MVP 0.1)

- Pas de subfinder, theHarvester, httpx (v0.2)
- Pas d'analyse code local (Semgrep, Gitleaks, OSV-Scanner) (v0.3)
- Pas de tests actifs (nmap, nuclei, ZAP) (v0.4)
- Pas d'API (Schemathesis), IaC, SBOM (plus tard)
- Pas de rapport HTML (plus tard)
- IA : Gemini seulement, offre gratuite = données potentiellement relues par Google

---

## 📞 Contact / Sécurité

Voir [SECURITY.md](SECURITY.md) pour signaler une vulnérabilité dans **secscan lui-même**.