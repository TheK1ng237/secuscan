"""Générateur de rapports Markdown (Client + Développeur) et JSON."""

from __future__ import annotations

from pathlib import Path
from datetime import datetime, timezone
from typing import Optional
import json
import html

from jinja2 import Environment, FileSystemLoader, select_autoescape

from secscan.domain.scan_result import ScanResult, SCHEMA_VERSION
from secscan.application.ports.report_writer import ReportWriter, ReportOutput
from secscan.application.ports.ai_provider import AIAnalysisResult
from secscan.domain.finding import Severity, FindingStatus
from secscan.infrastructure.config.settings import get_settings


class MarkdownReportWriter:
    """Génère analysis.json et report.md (deux lecteurs : Client + Développeur)."""

    def __init__(self, template_dir: Optional[Path] = None) -> None:
        self._settings = get_settings()
        self._template_dir = template_dir or Path(__file__).parent / "templates"
        self._env = Environment(
            loader=FileSystemLoader(str(self._template_dir)),
            autoescape=select_autoescape(["html", "xml"]),
            trim_blocks=True,
            lstrip_blocks=True,
        )
        # S'assurer que le dossier templates existe
        self._template_dir.mkdir(parents=True, exist_ok=True)

    def write(
        self,
        scan_result: ScanResult,
        ai_analysis: Optional[AIAnalysisResult] = None,
        output_dir: Optional[Path] = None,
        **options,
    ) -> ReportOutput:
        """Génère les deux fichiers de rapport."""
        output_dir = output_dir or self._settings.reports_dir
        output_dir.mkdir(parents=True, exist_ok=True)

        timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        target_host = scan_result.target.host if scan_result.target else "unknown"
        base_name = f"secscan_{target_host}_{timestamp}"

        json_path = output_dir / f"{base_name}.json"
        md_path = output_dir / f"{base_name}.md"

        # 1. Écrire analysis.json
        self._write_json(scan_result, ai_analysis, json_path, options.get("include_raw_evidence", False))

        # 2. Générer report.md via template Jinja2
        self._write_markdown(scan_result, ai_analysis, md_path)

        # 3. Résumé Client pour la console
        client_summary = self._build_client_summary(scan_result, ai_analysis)

        return ReportOutput(
            markdown_path=md_path,
            json_path=json_path,
            client_summary=client_summary,
        )

    def _write_json(
        self,
        scan_result: ScanResult,
        ai_analysis: Optional[AIAnalysisResult],
        path: Path,
        include_raw_evidence: bool,
    ) -> None:
        """Écrit analysis.json avec schema_version."""
        data = scan_result.to_dict(include_raw_evidence=include_raw_evidence)

        # Ajouter l'analyse IA si présente
        if ai_analysis:
            data["ai_analysis"] = {
                "model_used": ai_analysis.model_used,
                "generated_at": ai_analysis.generated_at.isoformat() if ai_analysis.generated_at else None,
                "findings_interpretation": ai_analysis.findings_interpretation,
                "summary": ai_analysis.summary,
                "risk_assessment": ai_analysis.risk_assessment,
                "recommendations_priority": ai_analysis.recommendations_priority,
                "truncated": ai_analysis.truncated,
                "error": ai_analysis.error,
            }

        # Écrire avec permissions restreintes (lecture propriétaire seulement)
        path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        try:
            path.chmod(0o600)
        except Exception:
            pass  # Windows ou FS sans support chmod

    def _write_markdown(
        self,
        scan_result: ScanResult,
        ai_analysis: Optional[AIAnalysisResult],
        path: Path,
    ) -> None:
        """Génère report.md via template Jinja2."""
        template = self._env.get_template("report.md.j2")

        # Préparer les données pour le template
        target = scan_result.target
        findings = scan_result.findings
        modules = scan_result.modules

        # Grouper les constats par sévérité pour l'affichage
        findings_by_severity = {}
        for sev in Severity:
            findings_by_severity[sev.value] = [f for f in findings if f.severity == sev]

        # Preuves indexées par ID pour référence
        evidence_by_id = {e.id: e for e in scan_result.evidence}

        markdown = template.render(
            schema_version=SCHEMA_VERSION,
            generated_at=datetime.now(timezone.utc).isoformat(),
            target=target.to_dict() if target else None,
            scope=scan_result.scope.to_dict() if scan_result.scope else None,
            modules=[m.to_dict() for m in modules],
            findings=findings,
            findings_by_severity=findings_by_severity,
            evidence_by_id=evidence_by_id,
            counts_by_severity=scan_result.counts_by_severity(),
            highest_severity=scan_result.highest_severity().value,
            interrupted=scan_result.interrupted,
            ai_analysis=ai_analysis,
            severity_order=[s.value for s in Severity],
            status_order=[s.value for s in FindingStatus],
        )

        path.write_text(markdown, encoding="utf-8")
        try:
            path.chmod(0o600)
        except Exception:
            pass

    def _build_client_summary(
        self,
        scan_result: ScanResult,
        ai_analysis: Optional[AIAnalysisResult],
    ) -> str:
        """Construit le résumé Client pour affichage console."""
        target = scan_result.target
        counts = scan_result.counts_by_severity()
        highest = scan_result.highest_severity().label_fr

        lines = [
            f"\n{'='*60}",
            f"secscan v0.1 - Rapport d'audit pour {target.host if target else 'cible inconnue'}",
            f"{'='*60}",
            f"Schéma: {SCHEMA_VERSION} | Généré: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}",
            f"Statut: {'INTERROMPU' if scan_result.interrupted else 'TERMINÉ'}",
            f"",
            f"CONSTATS PAR SÉVÉRITÉ :",
            f"  Critique:   {counts.get('critical', 0)}",
            f"  Élevé:      {counts.get('high', 0)}",
            f"  Moyen:      {counts.get('medium', 0)}",
            f"  Faible:     {counts.get('low', 0)}",
            f"  Info:       {counts.get('info', 0)}",
            f"  ─────────────────",
            f"  Total:      {sum(counts.values())}",
            f"",
            f"SÉVÉRITÉ MAXIMALE: {highest}",
        ]

        if ai_analysis and not ai_analysis.error:
            lines.extend([
                f"",
                f"IA: Analyse Gemini ({ai_analysis.model_used}) incluse",
            ])
        elif ai_analysis and ai_analysis.error:
            lines.extend([
                f"",
                f"IA: Erreur - {ai_analysis.error}",
            ])
        else:
            lines.extend([
                f"",
                f"IA: Désactivée (utilisez --ai pour l'activer)",
            ])

        if scan_result.interrupted:
            lines.extend([
                f"",
                f"⚠️  ATTENTION: Scan interrompu (Ctrl+C). Résultats partiels uniquement.",
            ])

        lines.append(f"{'='*60}")

        return "\n".join(lines)

    def get_template_info(self) -> dict:
        return {
            "template_dir": str(self._template_dir),
            "templates": ["report.md.j2"],
        }


# Créer le template par défaut s'il n'existe pas
def _ensure_default_template(template_dir: Path) -> None:
    template_path = template_dir / "report.md.j2"
    if not template_path.exists():
        template_dir.mkdir(parents=True, exist_ok=True)
        template_path.write_text(_DEFAULT_TEMPLATE, encoding="utf-8")


_DEFAULT_TEMPLATE = """# Rapport d'audit de sécurité - {{ target.host if target else 'Cible inconnue' }}

**Généré le :** {{ generated_at }}
**Version du schéma :** {{ schema_version }}
**Statut :** {% if interrupted %}⚠️ INTERROMPU (résultats partiels){% else %}Terminé{% endif %}

---

## 📋 PARTIE CLIENT — Résumé pour décideur non-technique

### 🎯 Objectif
Ce rapport présente les résultats d'un audit de sécurité **passif** sur l'application web **{{ target.url if target else 'N/A' }}**.
L'audit vérifie la configuration exposée publiquement (DNS, certificat TLS, en-têtes HTTP) sans tester activement de failles.

> **Légende des sévérités :**
> - **🔴 Critique** : Risque immédiat d'exploitation, interruption de service, ou fuite de données sensible. Action requise **immédiate**.
> - **🟠 Élevé** : Vulnérabilité exploitable dans des conditions réalistes. Correction **rapide** (jours).
> - **🟡 Moyen** : Affaiblissement de la posture de sécurité. Correction **planifiée** (semaines).
> - **🔵 Faible** : Information utile, risque limité. Correction **lors d'un prochain cycle**.
> - **⚪ Informationnel** : Constat sans risque direct, pour information.

### 📊 Vue d'ensemble

| Sévérité | Nombre | Constats principaux |
|----------|--------|---------------------|
{% for sev in severity_order %}
{% set sev_findings = findings_by_severity.get(sev, []) %}
{% if sev_findings %}
| {{ sev|upper }} | {{ sev_findings|length }} | {{ sev_findings[0].title }}{% if sev_findings|length > 1 %} (+{{ sev_findings|length - 1 }} autre{{ 's' if sev_findings|length > 2 else '' }}){% endif %} |
{% endif %}
{% endfor %}

**Sévérité maximale :** {{ highest_severity|upper }}

{% if ai_analysis and not ai_analysis.error %}
### 🤖 Analyse IA (Gemini {{ ai_analysis.model_used }})
> ⚠️ *Les éléments ci-dessous sont des **interprétations IA, à vérifier**. Ils ne modifient pas les constats techniques.*

**Résumé exécutif :**
{{ ai_analysis.summary }}

**Évaluation de risque :**
{{ ai_analysis.risk_assessment }}

**Priorités d'action :**
{{ ai_analysis.recommendations_priority }}

{% for interp in ai_analysis.findings_interpretation %}
> **Constat {{ interp.finding_id }}** : {{ interp.interpretation }}
{% endfor %}
{% endif %}

### ✅ Points favorables
{% set positive = [] %}
{% for f in findings %}
{% if f.severity.value in ['info', 'low'] and f.status.value == 'observed' %}
{% set _ = positive.append(f) %}
{% endif %}
{% endfor %}
{% if positive %}
{% for f in positive[:5] %}
- **{{ f.title }}** : {{ f.impact[:150] }}{% if f.impact|length > 150 %}...{% endif %}
{% endfor %}
{% else %}
Aucun point favorable significatif détecté.
{% endif %}

### ⚠️ Décision attendue
{% set critical_high = findings|selectattr('severity.value', 'in', ['critical', 'high'])|list %}
{% if critical_high %}
**Action requise :** {{ critical_high|length }} constat{{ 's' if critical_high|length > 1 else '' }} de sévérité **Critique ou Élevé** détecté{{ 's' if critical_high|length > 1 else '' }}.
Correction prioritaire recommandée avant mise en production / exposition publique.
{% else %}
**Surveillance :** Aucun constat critique/élevé. Maintenir les bonnes pratiques et revérifier à chaque déploiement.
{% endif %}

### 📌 Limites de cet audit
- **Passif uniquement** : Aucune tentative d'exploitation, injection, ou contournement.
- **Surface externe** : Seule la configuration exposée publiquement est analysée.
- **Instantané** : Résultats valables au moment du scan uniquement.
- **Pas de test applicatif** : Logique métier, authentification, autorisation non testées.
- **IA optionnelle** : Les interprétations IA sont indicatives, non contractuelles.

---

## 🔧 PARTIE DÉVELOPPEUR — Constats techniques avec preuves

### 🎯 Cible
- **URL :** {{ target.url if target else 'N/A' }}
- **Hôte :** {{ target.host if target else 'N/A' }}
- **Port :** {{ target.port if target else 'N/A' }}
- **Schéma :** {{ target.scheme if target else 'N/A' }}
- **IP directe :** {{ 'Oui' if target and target.is_ip else 'Non' }}

{% if scope %}
### 📐 Périmètre
- **Tests actifs autorisés :** {{ 'Oui' if scope.allow_active else 'Non' }}
- **Jeton DNS TXT :** {{ 'Configuré' if scope.dns_txt_token else 'Non configuré' }}
- **Vérification DNS TXT :** {{ 'Réussie' if scope.dns_txt_verified else 'Non effectuée/Échouée' }}
- **Sous-domaines autorisés :** {{ scope.subdomains|join(', ') if scope.subdomains else 'Aucun' }}
{% endif %}

### 📦 Modules exécutés
| Module | Statut | Durée | Preuves | Erreur |
|--------|--------|-------|---------|--------|
{% for m in modules %}
| {{ m.name }} | {{ m.status }} | {{ m.duration_ms }}ms | {{ m.evidence_ids|length }} | {{ m.error or '—' }} |
{% endfor %}

---

### 🔍 Constats détaillés

{% for sev in severity_order %}
{% set sev_findings = findings_by_severity.get(sev, []) %}
{% if sev_findings %}

#### {{ sev|upper }} ({{ sev_findings|length }})

{% for finding in sev_findings %}
##### {{ finding.id }} — {{ finding.title }}

| Propriété | Valeur |
|-----------|--------|
| **Sévérité** | {{ finding.severity.label_fr }} |
| **Confiance** | {{ finding.confidence.label_fr }} |
| **Statut** | {{ finding.status.label_fr }} |
| **Actif** | {{ finding.asset }} |
| **Preuves** | {{ finding.evidence_ids|join(', ') }} |
| **Références** | {{ finding.references|join(', ') if finding.references else '—' }} |

**Impact (pour le client) :**
{{ finding.impact }}

**Recommandation (pour le développeur) :**
{{ finding.recommendation }}

**Preuves citées :**
{% for eid in finding.evidence_ids %}
{% set ev = evidence_by_id.get(eid) %}
{% if ev %}
- **{{ eid }}** ({{ ev.collector }}): {{ ev.value.masked[:300] }}{% if ev.value.masked|length > 300 %}...{% endif %}
{% else %}
- **{{ eid }}** : *Preuve non trouvée*
{% endif %}
{% endfor %}

{% if finding.code_location %}
**Localisation code (suspectée, non prouvée) :**
`{{ finding.code_location }}`
{% endif %}

---
{% endfor %}
{% endif %}
{% endfor %}

---

### ⏭️ Contrôles non exécutés / Partiels
{% set skipped_failed = modules|selectattr('status', 'in', ['skipped', 'failed', 'partial'])|list %}
{% if skipped_failed %}
| Module | Statut | Raison |
|--------|--------|--------|
{% for m in skipped_failed %}
| {{ m.name }} | {{ m.status }} | {{ m.error or 'Non spécifié' }} |
{% endfor %}
{% else %}
Tous les modules MVP ont été exécutés avec succès.
{% endif %}

---

### 📎 Annexe technique

#### Schéma des données
- **schema_version** : {{ schema_version }}
- **Target** : {{ target.to_dict()|tojson if target else 'null' }}
- **Scope** : {{ scope.to_dict()|tojson if scope else 'null' }}
- **Modules** : {{ modules|tojson }}
- **Evidence count** : {{ evidence_by_id|length }}
- **Findings count** : {{ findings|length }}

#### Codes de sortie
- `0` : Succès, aucun constat au-dessus du seuil (par défaut: medium)
- `1` : Constats détectés au-dessus du seuil
- `2` : Erreur technique (cible invalide, timeout, etc.)
- `3` : Cible refusée (anti-SSRF, périmètre non autorisé)

#### Confidentialité
- Les rapports sont écrits en permissions restreintes (600).
- Données sensibles masquées **avant** écriture (cookies, tokens, IPs privées, emails).
- Preuves brutes non incluses par défaut (`include_raw_evidence=false`).
- Analyse IA : seules les preuves **masquées** sont envoyées.

---

*Rapport généré par secscan v0.1 — Outil d'audit de sécurité passif pour applications web*
"""

# Auto-créer le template au chargement du module
_ensure_default_template(Path(__file__).parent / "templates")