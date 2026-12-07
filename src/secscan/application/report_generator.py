"""Générateur de rapports - Phase 4.

Produit des rapports JSON, HTML, Markdown, SARIF à partir des résultats de scan.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from uuid import uuid4

from secscan.domain.target import Target
from secscan.domain.scope import Scope
from secscan.domain.evidence import Evidence
from secscan.domain.finding import Finding, FindingSummary
from secscan.application.ports.scanner import ScannerResult, ModuleStatus


@dataclass(frozen=True, slots=True)
class ScanReport:
    """Rapport complet d'un scan."""

    # Métadonnées du scan
    scan_id: str
    target: Target
    scope: Optional[Scope]
    started_at: datetime
    completed_at: datetime
    duration_ms: int

    # Résultats par module
    scanner_results: tuple[ScannerResult, ...]

    # Preuves et findings
    evidences: tuple[Evidence, ...]
    findings: tuple[Finding, ...]

    # Résumé
    summary: FindingSummary

    @classmethod
    def create(
        cls,
        target: Target,
        scope: Optional[Scope],
        scanner_results: list[ScannerResult],
        evidences: list[Evidence],
        findings: list[Finding],
        started_at: datetime,
    ) -> ScanReport:
        """Crée un rapport complet."""
        completed_at = datetime.now(timezone.utc)
        duration_ms = int((completed_at - started_at).total_seconds() * 1000)
        summary = FindingSummary(
            total=0, by_severity={}, critical_count=0, high_count=0,
            medium_count=0, low_count=0, info_count=0, by_source={}, by_rule={}
        )
        if findings:
            from secscan.domain.finding import summarize_findings
            summary = summarize_findings(findings)

        return cls(
            scan_id=f"scan_{uuid4().hex[:12]}",
            target=target,
            scope=scope,
            started_at=started_at,
            completed_at=completed_at,
            duration_ms=duration_ms,
            scanner_results=tuple(scanner_results),
            evidences=tuple(evidences),
            findings=tuple(findings),
            summary=summary,
        )

    def to_dict(self, include_raw_evidence: bool = False) -> dict:
        """Sérialisation complète en dictionnaire."""
        scanner_results = []
        for result in self.scanner_results:
            to_dict = getattr(result, "to_dict", None)
            serialized = None
            if callable(to_dict):
                candidate = to_dict()
                if isinstance(candidate, dict):
                    serialized = candidate
            if serialized is not None:
                scanner_results.append(serialized)
            else:
                raw_status = getattr(result, "status", None)
                status = getattr(raw_status, "value", "failed")
                if not isinstance(status, str):
                    status = "failed"
                raw_module_name = getattr(result, "module_name", "")
                module_name = raw_module_name if isinstance(raw_module_name, str) else ""
                raw_error = getattr(result, "error", None)
                error = raw_error if isinstance(raw_error, str) else None
                raw_tool_version = getattr(result, "tool_version", None)
                tool_version = raw_tool_version if isinstance(raw_tool_version, str) else None
                evidence_ids = []
                raw_evidence_ids = getattr(result, "evidence_ids", ())
                if isinstance(raw_evidence_ids, (list, tuple)):
                    evidence_ids = [
                        evidence_id for evidence_id in raw_evidence_ids
                        if isinstance(evidence_id, str)
                    ]
                scanner_results.append({
                    "module_name": module_name,
                    "evidence_ids": evidence_ids,
                    "status": status,
                    "duration_ms": getattr(result, "duration_ms", 0)
                    if isinstance(getattr(result, "duration_ms", 0), (int, float))
                    else 0,
                    "error": error,
                    "tool_version": tool_version,
                })
        return {
            "scan_id": self.scan_id,
            "target": self.target.to_dict(),
            "scope": self.scope.to_dict() if self.scope else None,
            "started_at": self.started_at.isoformat(),
            "completed_at": self.completed_at.isoformat(),
            "duration_ms": self.duration_ms,
            "duration_human": self._format_duration(self.duration_ms),
            "scanner_results": scanner_results,
            "evidences": [e.to_dict(include_raw=include_raw_evidence) for e in self.evidences],
            "findings": [f.to_dict() for f in self.findings],
            "summary": self.summary.to_dict(),
        }

    def _format_duration(self, ms: int) -> str:
        """Formatte une durée en ms en texte lisible."""
        if ms < 1000:
            return f"{ms}ms"
        s = ms / 1000
        if s < 60:
            return f"{s:.1f}s"
        m = s / 60
        return f"{m:.1f}m"

    def to_json(self, include_raw_evidence: bool = False, indent: int = 2) -> str:
        """Sérialisation JSON."""
        return json.dumps(self.to_dict(include_raw_evidence), ensure_ascii=False, indent=indent)

    def save_json(self, path: Path, include_raw_evidence: bool = False) -> None:
        """Sauvegarde le rapport en JSON."""
        path.write_text(self.to_json(include_raw_evidence), encoding="utf-8")


class ReportGenerator:
    """Générateur de rapports multi-formats."""

    def __init__(self, template_dir: Optional[Path] = None) -> None:
        self.template_dir = template_dir or Path(__file__).parent / "templates"

    def generate_json(self, report: ScanReport, include_raw: bool = False) -> str:
        """Génère un rapport JSON."""
        return report.to_json(include_raw_evidence=include_raw)

    def generate_markdown(self, report: ScanReport) -> str:
        """Génère un rapport Markdown (format Client / Executive)."""
        lines = [
            f"# Rapport d'audit de sécurité - {report.target.host}",
            "",
            f"**Scan ID:** {report.scan_id}",
            f"**Cible:** {report.target.url}",
            f"**Date:** {report.started_at.strftime('%Y-%m-%d %H:%M:%S UTC')}",
            f"**Durée:** {report._format_duration(report.duration_ms)}",
            f"**Score de risque:** {report.summary.risk_score} / {self._max_possible_score(report.findings)}",
            f"**Sévérité max:** {report.summary.max_severity_label}",
            "",
            "## Résumé des constats",
            "",
            "| Sévérité | Nombre |",
            "|----------|--------|",
        ]

        for sev, label in [
            ("critical", "🔴 Critique"),
            ("high", "🟠 Élevé"),
            ("medium", "🟡 Moyen"),
            ("low", "🟢 Faible"),
            ("info", "🔵 Informationnel"),
        ]:
            count = report.summary.by_severity.get(sev, 0)
            if count > 0:
                lines.append(f"| {label} | {count} |")

        lines.append("")
        lines.append("### Par source")
        lines.append("")
        lines.append("| Source | Constats |")
        lines.append("|--------|----------|")
        for source, count in sorted(report.summary.by_source.items()):
            lines.append(f"| {source.upper()} | {count} |")

        lines.append("")
        lines.append("## Détail des constats")
        lines.append("")

        # Grouper par sévérité
        for severity in [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]:
            sev_findings = [f for f in report.findings if f.severity == severity]
            if not sev_findings:
                continue

            sev_label = severity.label
            lines.append(f"### {sev_label} ({len(sev_findings)})")
            lines.append("")

            for finding in sev_findings:
                lines.append(f"#### {finding.rule_name}")
                lines.append("")
                lines.append(f"**ID:** `{finding.rule_id}`  ")
                lines.append(f"**Source:** {finding.source.upper()}  ")
                lines.append(f"**Collecteur:** {finding.collector}  ")
                lines.append(f"**Sévérité:** {finding.severity.label}  ")
                lines.append("")
                lines.append(f"**Description:** {finding.description}")
                lines.append("")

                if finding.remediation:
                    lines.append(f"**Remédiation:** {finding.remediation}")
                    lines.append("")

                if finding.references:
                    lines.append(f"**Références:** {', '.join(finding.references)}")
                    lines.append("")

                if finding.metadata:
                    lines.append("**Contexte:**")
                    for k, v in finding.metadata.items():
                        lines.append(f"- {k}: {v}")
                    lines.append("")

                lines.append("---")
                lines.append("")

        # Modules exécutés
        lines.append("## Modules d'audit exécutés")
        lines.append("")
        lines.append("| Module | Statut | Durée | Version | Preuves |")
        lines.append("|--------|--------|-------|---------|---------|")
        for sr in report.scanner_results:
            lines.append(
                f"| {sr.module_name} | {sr.status.value} | "
                f"{sr.duration_ms}ms | {sr.tool_version} | {len(sr.evidence)} |"
            )

        lines.append("")
        lines.append("---")
        lines.append("")
        lines.append(f"*Rapport généré par secscan v0.1 - {datetime.now(timezone.utc).isoformat()}*")

        return "\n".join(lines)

    def generate_html(self, report: ScanReport) -> str:
        """Génère un rapport HTML interactif."""
        md = self.generate_markdown(report)
        # Conversion basique Markdown -> HTML (pour MVP)
        # Une version complète utiliserait markdown2 ou similar
        html = self._markdown_to_html(md)

        return f"""<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Rapport secscan - {report.target.host}</title>
    <style>
        {self._get_css()}
    </style>
</head>
<body>
    <div class="container">
        {html}
    </div>
    <script>
        {self._get_js()}
    </script>
</body>
</html>"""

    def _markdown_to_html(self, md: str) -> str:
        """Conversion basique Markdown -> HTML."""
        import re

        html = md
        # Headers
        html = re.sub(r'^### (.*?)$', r'<h3>\1</h3>', html, flags=re.MULTILINE)
        html = re.sub(r'^## (.*?)$', r'<h2>\1</h2>', html, flags=re.MULTILINE)
        html = re.sub(r'^# (.*?)$', r'<h1>\1</h1>', html, flags=re.MULTILINE)
        # Bold
        html = re.sub(r'\*\*(.*?)\*\*', r'<strong>\1</strong>', html)
        # Code inline
        html = re.sub(r'`([^`]+)`', r'<code>\1</code>', html)
        # Lists
        html = re.sub(r'^- (.*?)$', r'<li>\1</li>', html, flags=re.MULTILINE)
        html = re.sub(r'(<li>.*</li>)', r'<ul>\1</ul>', html, flags=re.DOTALL)
        # Tables (très basique)
        # Paragraphes
        html = re.sub(r'\n\n', '</p><p>', html)
        html = f"<p>{html}</p>"
        # Horizontal rule
        html = html.replace("---", "<hr>")
        return html

    def _get_css(self) -> str:
        return """
        * { box-sizing: border-box; }
        body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; line-height: 1.6; color: #1f2937; max-width: 1000px; margin: 0 auto; padding: 20px; background: #f9fafb; }
        .container { background: white; padding: 40px; border-radius: 8px; box-shadow: 0 1px 3px rgba(0,0,0,0.1); }
        h1 { color: #111827; border-bottom: 2px solid #e5e7eb; padding-bottom: 10px; }
        h2 { color: #1f2937; margin-top: 30px; border-bottom: 1px solid #e5e7eb; padding-bottom: 5px; }
        h3 { color: #374151; margin-top: 20px; }
        h4 { color: #4b5563; }
        code { background: #f3f4f6; padding: 2px 6px; border-radius: 4px; font-family: 'Monaco', 'Consolas', monospace; font-size: 0.9em; }
        pre { background: #1f2937; color: #e5e7eb; padding: 16px; border-radius: 6px; overflow-x: auto; }
        pre code { background: none; padding: 0; color: inherit; }
        table { width: 100%; border-collapse: collapse; margin: 16px 0; }
        th, td { padding: 10px; text-align: left; border-bottom: 1px solid #e5e7eb; }
        th { background: #f9fafb; font-weight: 600; }
        tr:hover { background: #f9fafb; }
        .severity-critical { color: #7f1d1d; font-weight: bold; }
        .severity-high { color: #ef4444; font-weight: bold; }
        .severity-medium { color: #f59e0b; font-weight: bold; }
        .severity-low { color: #22c55e; font-weight: bold; }
        .severity-info { color: #3b82f6; }
        hr { border: none; border-top: 1px solid #e5e7eb; margin: 24px 0; }
        .finding { border-left: 4px solid #e5e7eb; padding-left: 16px; margin: 16px 0; }
        .finding.critical { border-color: #7f1d1d; background: #fef2f2; }
        .finding.high { border-color: #ef4444; background: #fef2f2; }
        .finding.medium { border-color: #f59e0b; background: #fffbeb; }
        .finding.low { border-color: #22c55e; background: #f0fdf4; }
        .finding.info { border-color: #3b82f6; background: #eff6ff; }
        .badge { display: inline-block; padding: 2px 8px; border-radius: 9999px; font-size: 0.75rem; font-weight: 600; }
        .badge-critical { background: #7f1d1d; color: white; }
        .badge-high { background: #ef4444; color: white; }
        .badge-medium { background: #f59e0b; color: white; }
        .badge-low { background: #22c55e; color: white; }
        .badge-info { background: #3b82f6; color: white; }
        .summary-cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 16px; margin: 24px 0; }
        .summary-card { background: #f9fafb; padding: 16px; border-radius: 8px; text-align: center; }
        .summary-card .count { font-size: 2rem; font-weight: bold; }
        .summary-card .label { font-size: 0.875rem; color: #6b7280; }
    """

    def _get_js(self) -> str:
        return """
        // Interactivité simple : filtrage par sévérité
        document.addEventListener('DOMContentLoaded', () => {
            const buttons = document.querySelectorAll('.filter-btn');
            const findings = document.querySelectorAll('.finding');

            buttons.forEach(btn => {
                btn.addEventListener('click', () => {
                    const severity = btn.dataset.severity;
                    buttons.forEach(b => b.classList.remove('active'));
                    btn.classList.add('active');

                    findings.forEach(f => {
                        if (severity === 'all' || f.dataset.severity === severity) {
                            f.style.display = 'block';
                        } else {
                            f.style.display = 'none';
                        }
                    });
                });
            });
        });
        """

    def _max_possible_score(self, findings: list[Finding]) -> int:
        """Score maximum théorique (si tout était CRITICAL)."""
        return len(findings) * 20

    def generate_sarif(self, report: ScanReport) -> str:
        """Génère un rapport SARIF 2.1.0 (standard pour intégration CI/CD)."""
        sarif = {
            "$schema": "https://schemastore.azurewebsites.net/schemas/json/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "secscan",
                        "version": "0.1.0",
                        "informationUri": "https://github.com/example/secscan",
                        "rules": []
                    }
                },
                "results": [],
                "invocations": [{
                    "executionSuccessful": True,
                    "startTimeUtc": report.started_at.isoformat(),
                    "endTimeUtc": report.completed_at.isoformat(),
                }]
            }]
        }

        # Mapper les règles
        rule_map = {}
        for finding in report.findings:
            if finding.rule_id not in rule_map:
                rule_map[finding.rule_id] = {
                    "id": finding.rule_id,
                    "name": finding.rule_name,
                    "shortDescription": {"text": finding.description},
                    "fullDescription": {"text": finding.description},
                    "defaultConfiguration": {"level": self._severity_to_sarif_level(finding.severity)},
                    "helpUri": finding.references[0] if finding.references else "",
                    "properties": {"tags": list(finding.tags), "precision": "high"},
                }

            # Résultat SARIF
            result = {
                "ruleId": finding.rule_id,
                "level": self._severity_to_sarif_level(finding.severity),
                "message": {"text": finding.description},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": report.target.url},
                        "region": {"startLine": 1}
                    }
                }],
                "properties": {
                    "severity": finding.severity.value,
                    "source": finding.source,
                    "collector": finding.collector,
                    "evidenceIds": list(finding.evidence_ids),
                    "remediation": finding.remediation or "",
                }
            }
            sarif["runs"][0]["results"].append(result)

        sarif["runs"][0]["tool"]["driver"]["rules"] = list(rule_map.values())

        return json.dumps(sarif, ensure_ascii=False, indent=2)

    def _severity_to_sarif_level(self, severity: "Severity") -> str:
        """Mappe sévérité secscan vers niveau SARIF."""
        from secscan.domain.severity import Severity
        mapping = {
            Severity.CRITICAL: "error",
            Severity.HIGH: "error",
            Severity.MEDIUM: "warning",
            Severity.LOW: "note",
            Severity.INFO: "note",
        }
        return mapping.get(severity, "note")

    def save_report(self, report: ScanReport, output_dir: Path, formats: list[str] = None) -> dict[str, Path]:
        """Sauvegarde le rapport dans plusieurs formats."""
        formats = formats or ["json", "md", "html", "sarif"]
        output_dir.mkdir(parents=True, exist_ok=True)

        saved = {}
        base_name = f"{report.scan_id}_{report.target.host.replace(':', '_')}"

        if "json" in formats:
            path = output_dir / f"{base_name}.json"
            report.save_json(path)
            saved["json"] = path

        if "md" in formats:
            path = output_dir / f"{base_name}.md"
            path.write_text(self.generate_markdown(report), encoding="utf-8")
            saved["md"] = path

        if "html" in formats:
            path = output_dir / f"{base_name}.html"
            path.write_text(self.generate_html(report), encoding="utf-8")
            saved["html"] = path

        if "sarif" in formats:
            path = output_dir / f"{base_name}.sarif"
            path.write_text(self.generate_sarif(report), encoding="utf-8")
            saved["sarif"] = path

        return saved


# Import pour les annotations de type
from secscan.domain.severity import Severity