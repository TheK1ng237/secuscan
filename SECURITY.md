# Politique de sécurité - secscan

## 🔒 Signalement d'une vulnérabilité

Si vous découvrez une vulnérabilité de sécurité **dans secscan lui-même**, merci de la signaler **privément** :

**Email** : security@votre-domaine.com (à remplacer)

**Ne créez PAS d'issue publique** pour les vulnérabilités.

Incluez dans votre signalement :
- Description de la vulnérabilité
- Étapes de reproduction
- Impact potentiel
- Version affectée
- Toute preuve de concept (si applicable)

## ⏱️ Processus de traitement

1. **Accusé de réception** : sous 48h ouvrées
2. **Évaluation** : sous 5 jours ouvrés
3. **Correction** : selon gravité (critique < 7 jours, élevé < 30 jours)
4. **Divulgation coordonnée** : après publication du correctif

## 🛡️ Mesures de sécurité intégrées

### Pour les utilisateurs de secscan

| Mesure | Description |
|--------|-------------|
| **Passif par défaut** | Aucun test actif sans configuration explicite |
| **Anti-SSRF** | Validation stricte des cibles (boucle locale, privé, link-local, métadonnées cloud bloqués) |
| **Anti DNS Rebinding** | Connexion à l'IP validée, revalidation à chaque redirection |
| **Masquage données** | Cookies, tokens, clés, emails, IPs privées masqués avant écriture/envoi IA |
| **Permissions fichiers** | Rapports en `0o600` (lecture propriétaire) |
| **Aucune exploitation** | Pas de force brute, DoS, contournement |

### Pour les contributeurs

- Dépendances verrouillées avec empreintes (`uv.lock` + hashes)
- Actions GitHub épinglées par SHA
- `Dependabot` pour alertes de sécurité
- `pip-audit` / `safety` en CI
- Recherche de secrets (`trufflehog` / `gitleaks`) en CI

## 📋 Versions supportées

| Version | Supportée |
|---------|-----------|
| 0.1.x (MVP) | ✅ Oui (version actuelle) |

## 🏷️ Divulgation

Après correction, un avis de sécurité sera publié dans :
- `CHANGELOG.md`
- GitHub Security Advisories
- Release notes

## ⚠️ Rappel légal

`secscan` est un outil d'audit **défensif** pour vos propres applications ou celles dont vous avez l'**autorisation écrite**.

L'utilisation sur des tiers sans autorisation est **illégale** dans la plupart des juridictions.

Les auteurs ne sont **pas responsables** de l'usage fait de cet outil.