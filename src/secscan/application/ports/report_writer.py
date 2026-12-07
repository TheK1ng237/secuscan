"""Interface ReportWriter - Port pour la génération de rapports."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Protocol, Optional
from pathlib import Path

from secscan.domain.scan_result import ScanResult
from secscan.application.ports.ai_provider import AIAnalysisResult


@dataclass(frozen=True, slots=True)
class ReportOutput:
    """Résultat de la génération de rapport.

    Attributes:
        markdown_path: Chemin du fichier report.md généré.
        json_path: Chemin du fichier analysis.json généré.
        client_summary: Résumé texte pour la partie Client (pour affichage console).
    """

    markdown_path: Path
    json_path: Path
    client_summary: str


class ReportWriter(Protocol):
    """Interface (Port) pour l'écriture de rapports.

    Produit deux fichiers :
    - analysis.json : Données brutes structurées (schema_version, target, evidence, findings, modules)
    - report.md : Rapport Markdown en français à deux lecteurs (Client + Développeur)
    """

    @abstractmethod
    def write(
        self,
        scan_result: ScanResult,
        ai_analysis: Optional[AIAnalysisResult] = None,
        output_dir: Optional[Path] = None,
        **options,
    ) -> ReportOutput:
        """Génère les fichiers de rapport.

        Args:
            scan_result: Résultat complet du scan.
            ai_analyse: Résultat optionnel de l'analyse IA.
            output_dir: Répertoire de sortie (défaut: settings.REPORTS_DIR).
            **options: Options (ex: inclure_raw_evidence=False).

        Returns:
            ReportOutput avec chemins des fichiers générés.

        Note:
            - Le rapport Client n'utilise JAMAIS de jargon sans explication.
            - Le rapport Développeur cite les evidence_ids pour chaque constat.
            - Les deux parties listent les MÊMES constats avec les MÊMES sévérités.
            - Les données sensibles sont déjà masquées dans Evidence (masquage à la collecte).
        """
        ...

    @abstractmethod
    def get_template_info(self) -> dict:
        """Informations sur les templates utilisés (pour debug/transparence)."""
        ...