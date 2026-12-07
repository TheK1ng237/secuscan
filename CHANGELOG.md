# Changelog - secscan

Tous les changements notables sont documentés ici.

Le format suit [Keep a Changelog](https://keepachangelog.com/fr/1.0.0/),
et le projet respecte [Semantic Versioning](https://semver.org/lang/fr/).

## [Unreleased]

### Ajouté
- Structure initiale du projet (Clean Architecture)
- Modèles de domaine : Target, Scope, Evidence, Finding, ScanResult
- Règles de sévérité déterministes (28 règles MVP)
- Scanners passifs : RDAP, DNS, HTTP, TLS
- Interface IA optionnelle (Gemini) avec validation des evidence_ids
- Générateur de rapports Markdown (Client + Développeur) + JSON
- CLI Typer avec commandes `scan`, `tools-check`, `init-scope`, `version`
- Tests d'architecture (Clean Architecture)
- Tests unitaires domaine
- Configuration via `.env` / pydantic-settings
- Masquage automatique données sensibles
- Validation anti-SSRF (IPv4/IPv6, loopback, privé, link-local, métadonnées cloud)

### Sécurité
- Dépendances verrouillées avec empreintes (à compléter après `uv lock`)
- Pas de LiteLLM, pas de Trivy (compromis mars 2026)
- Rapports en permissions 0o600

## [0.1.0] - 2026-12-04

### Ajouté
- Version MVP 0.1 - Première version fonctionnelle
- Collecte RDAP/WHOIS, DNS (A, AAAA, MX, NS, TXT, CAA, DNSSEC, SPF, DMARC)
- Collecte HTTP (headers sécurité, cookies, redirections, technologies, security.txt)
- Collecte TLS (certificat, chaîne, validité, SAN, versions, hostname match)
- 28 règles de sévérité déterministes
- Rapport bi-lecteur (Client non-technique + Développeur technique)
- IA optionnelle Gemini (désactivée par défaut)
- Anti-SSRF, masquage, permissions restreintes

## [0.1.1] - 2026-12-04 (Phase 2)

### Ajouté - Sécurité renforcée (Phase 2)
- **TargetValidator** : Validateur de cible renforcé avec ipaddress, réseaux CIDR interdits
- **Validation DNS asynchrone** : Résolution + validation de toutes les IPs (anti DNS rebinding)
- **TokenBucketRateLimiter** : Rate limiting Token Bucket par hôte:port avec burst
- **GlobalRateLimiter** : Gestionnaire de limiters globaux
- **RedirectValidator** : Validation complète des chaînes de redirection (boucles, schémas, IPs privées, limite max)
- **EnhancedMasking** : Masquage avancé contextuel (JSON, headers, body) avec règles extensibles
- **Masquage IPv6** : Link-local (fe80::/10), ULA (fc00::/7), loopback (::1)
- **Masquage clés privées PEM** : Détection et masquage complet
- **Masquage JSON contextuel** : Champs sensibles par nom (password, api_key, secret, token, etc.)
- **Tests de sécurité** : `tests/test_security_phase2.py` avec 50+ scénarios d'attaque

### Modifié
- `Target.from_url()` utilise maintenant `TargetValidator` (Phase 2)
- `BaseScanner` utilise `TokenBucketRateLimiter` et `EnhancedMasking`
- `HTTPScanner` valide les redirections avec `RedirectValidator`
- `EvidenceValue` utilise `EnhancedMasking` avec traçabilité des règles appliquées

### Sécurité
- Couverture complète anti-SSRF (IPv4 + IPv6, hostnames, résolution DNS, redirections)
- Rate limiting par hôte:port indépendant
- Masquage avant écriture ET avant envoi IA
- Audit trail des règles de masquage appliquées

---

## Légende

- **Ajouté** : nouvelles fonctionnalités
- **Modifié** : changements sur fonctionnalités existantes
- **Déprécié** : fonctionnalités bientôt supprimées
- **Supprimé** : fonctionnalités supprimées
- **Corrigé** : corrections de bugs
- **Sécurité** : corrections de vulnérabilités