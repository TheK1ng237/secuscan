"""Cas d'usage : Générer le rapport final."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from secscan.domain.scan_result import ScanResult
from secscan.application.ports.report_writer import ReportWriter
from secscan.application.ports.ai_provider import AIProvider, AIAnalysisResult
from secscan.application.ports.result_store import ResultStore


@dataclass(frozen=True, slots=True)
class ReportConfig:
    """Configuration de la génération de rapport."""

    scan_result_path: Optional[Path] = None  # Si None, utilise le scan_result passé directement
    enable_ai: bool = False
    output_dir: Optional[Path] = None
    include_raw_evidence: bool = False


class GenerateReportUseCase:
    """Génère les rapports (JSON + Markdown) à partir d'un ScanResult.

    Optionnel : lance l'analyse IA avant génération.
    """

    def __init__(
        self,
        report_writer: ReportWriter,
        ai_provider: Optional[AIProvider],
        result_store: ResultStore,
        config: ReportConfig,
    ) -> None:
        self.report_writer = report_writer
        self.ai_provider = ai_provider
        self.result_store = result_store
        self.config = config

    async def execute(self, scan_result: Optional[ScanResult] = None) -> tuple[Path, Path, Optional[AIAnalysisResult]]:
        """Génère les rapports.

        Args:
            scan_result: Résultat du scan (si None, charge depuis config.scan_result_path).

        Returns:
            Tuple (markdown_path, json_path, ai_analysis_result).
        """
        # Charger le scan result si nécessaire
        if scan_result is None:
            if self.config.scan_result_path is None:
                raise ValueError("scan_result ou config.scan_result_path requis")
            scan_result = self.result_store.load(self.config.scan_result_path)

        # Analyse IA optionnelle
        ai_analysis = None
        if self.config.enable_ai and self.ai_provider:
            if await self.ai_provider.check_availability():
                print(f"[IA] Analyse avec {self.ai_provider.name} ({self.ai_provider.model})...")
                # Préparer les preuves masquées pour l'IA
                evidence_map = {e.id: e for e in scan_result.evidence}
                ai_analysis = await self.ai_provider.analyze(scan_result, evidence_map)
                if ai_analysis.error:
                    print(f"[IA] Erreur: {ai_analysis.error} - rapport généré sans IA")
                    ai_analysis = None
            else:
                print("[IA] Fournisseur non disponible - rapport généré sans IA")

        # Générer les rapports
        output = self.report_writer.write(
            scan_result,
            ai_analysis=ai_analysis,
            output_dir=self.config.output_dir,
            include_raw_evidence=self.config.include_raw_evidence,
        )

        print(f"[OK] Rapport JSON: {output.json_path}")
        print(f"[OK] Rapport Markdown: {output.markdown_path}")
        print(output.client_summary)

        return output.markdown_path, output.json_path, ai_analysis