# Guide de contribution - secscan

Merci de votre intérêt pour contribuer à secscan ! 🎯

## 📋 Principes directeurs

1. **Pas de code factice** : Toute fonction doit avoir une implémentation réelle
2. **Tests obligatoires** : Ajouter des tests adaptés aux nouvelles fonctionnalités
3. **Clean Architecture** : Respecter le sens des dépendances
4. **Sécurité first** : Toute modification sensible doit être vérifiée pour ses impacts de sécurité
5. **Documentation** : README, docstrings, et CHANGELOGS à jour

## 🔧 Prérequis

- Python 3.12+
- uv (gestionnaire de paquets)
- Git

## 🚀 Démarrage rapide

```bash
# Fork & clone
git clone https://github.com/votre-fork/secscan.git
cd secscan

# Installer avec dépendances de dev
uv sync --frozen --extra dev

# Hooks pre-commit
uv run pre-commit install

# Vérifications statiques
uv run mypy src/
uv run ruff check src/
```

## ✅ Checklist avant PR

### Code
- [ ] `uv run ruff check src/` — pas d'erreurs
- [ ] `uv run ruff format src/` — formatage appliqué
- [ ] `uv run mypy src/` — types stricts OK

### Tests
- [ ] Nouveaux tests pour nouvelles fonctionnalités
- [ ] Couverture ≥ 80% sur `domain/` et `application/`
- [ ] Tests de sécurité pour toute modification critique (anti-SSRF, masquage, etc.)

### Documentation
- [ ] README mis à jour si nouvelle option/feature
- [ ] Docstrings sur fonctions/classes publiques
- [ ] CHANGELOG.md mis à jour (section "Unreleased")

### Sécurité
- [ ] Aucune donnée sensible en dur
- [ ] Masquage appliqué aux nouvelles preuves
- [ ] Validation anti-SSRF sur nouvelles entrées

## 🏗️ Structure des commits

```
type(scope): description courte

Description plus longue si nécessaire.

Refs: #issue-number
```

Types : `feat`, `fix`, `docs`, `test`, `refactor`, `security`, `chore`

Exemples :
```
feat(dns): ajout support enregistrement CAA
fix(http): masquage cookies SameSite=None
security(target): renforcement validation IPv6 loopback
test(domain): ajout tests règles sévérité TLS
```

## 🧪 Écrire des tests

### Ajouter des tests unitaires (domain/application)
```python
# Dans un fichier de test sous tests/
def test_nouvelle_regle_severite():
    from secscan.domain.finding import create_finding_from_rule
    finding = create_finding_from_rule("nouvelle_regle", "example.com:443", ["ev1"])
    assert finding.severity == Severity.HIGH
```

### Ajouter des tests d'intégration (infrastructure)
```python
# Dans un fichier de test sous tests/
@pytest.mark.integration
async def test_rdap_scanner_real():
    scanner = RDAPScanner()
    result = await scanner.scan(Target.from_url("https://example.com"))
    assert result.status == ModuleStatus.SUCCESS
```

### Ajouter des tests de sécurité (marqueur `security`)
```python
# Dans un fichier de test sous tests/
@pytest.mark.security
def test_anti_ssrf_block_private_ip():
    with pytest.raises(ValueError, match="privé"):
        Target.from_url("https://10.0.0.1")
```

## 🔍 Revue de code

Les PR sont revues sur :
1. **Architecture** : Respect des couches
2. **Sécurité** : Masquage, validation, pas de secrets
3. **Tests** : Couverture, pertinence, isolation
4. **Performance** : Pas de régression timeout/mémoire
5. **Lisibilité** : Nommage clair, docstrings, pas de magie

## 📦 Publication (maintainers only)

```bash
# Version bump (patch/minor/major)
uv version patch  # ou minor/major

# Tag & push
git tag v0.1.1
git push origin v0.1.1

# GitHub Actions publie sur PyPI (si configuré)
```

## 🤝 Code de conduite

- Respect mutuel
- Critique constructive
- Pas de tolérance pour harcèlement
- Signalement : conduct@votre-domaine.com

---

**Questions ?** Ouvrez une issue "question" ou discutez dans les PR.