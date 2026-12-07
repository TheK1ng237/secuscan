"""Orchestrateur de scan - Phase 5: Pipeline complet.

Coordinate: Target validation → Scanners → RulesEngine → ReportGenerator
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from secscan.domain.target import Target
from secscan.domain.scope import Scope
from secscan.domain.evidence import Evidence
from secscan.domain.finding import Finding
from secscan.application.ports.scanner import Scanner
from secscan.application.rules_engine import RulesEngine, RulesEngineConfig
from secscan.application.report_generator import ScanReport, ReportGenerator


@dataclass(slots=True)
class ScanConfig:
    """Configuration globale d'un scan."""

    target_url: str
    validate_dns: bool = True  # Anti DNS rebinding
    scanners: tuple[str, ...] = ("dns", "tls", "rdap", "http")
    rate_limit: float = 10.0
    rate_burst: int = 5
    timeout_seconds: int = 30
    user_agent: str = "secscan/0.1.0 (+https://github.com/example/secscan)"
    rules_config: Optional[RulesEngineConfig] = None
    output_dir: Optional[Path] = None
    output_formats: tuple[str, ...] = ("json", "md", "html", "sarif")
    include_raw_evidence: bool = False


@dataclass(frozen=True, slots=True)
class ScanResult:
    """Résultat complet d'un scan orchestré."""

    target: Target
    scan_report: ScanReport
    saved_files: dict[str, Path]
    success: bool
    error: Optional[str] = None


class ScanOrchestrator:
    """Orchestrateur du pipeline de scan complet."""

    def __init__(self, config: ScanConfig) -> None:
        self.config = config
        self._scanners: dict[str, Scanner] = {}
        self._rules_engine = RulesEngine(config.rules_config or RulesEngineConfig())
        self._report_generator = ReportGenerator()
        self._init_scanners()

    def _init_scanners(self) -> None:
        """Initialise les scanners selon la configuration."""
        import importlib

        base_module = importlib.import_module("secscan.infrastructure.scanners.base")
        scanner_modules = {
            "dns": importlib.import_module("secscan.infrastructure.scanners.dns_scanner"),
            "tls": importlib.import_module("secscan.infrastructure.scanners.tls_scanner"),
            "rdap": importlib.import_module("secscan.infrastructure.scanners.rdap_scanner"),
            "http": importlib.import_module("secscan.infrastructure.scanners.http_scanner"),
        }
        BaseScannerConfig = base_module.BaseScannerConfig
        DNSScanner = scanner_modules["dns"].DNSScanner
        TLSScanner = scanner_modules["tls"].TLSScanner
        RDAPScanner = scanner_modules["rdap"].RDAPScanner
        HTTPScanner = scanner_modules["http"].HTTPScanner
        scanner_config = BaseScannerConfig(
            timeout_seconds=self.config.timeout_seconds,
            rate_limit=self.config.rate_limit,
            rate_burst=self.config.rate_burst,
            user_agent=self.config.user_agent,
        )

        scanner_map = {
            "dns": DNSScanner(scanner_config),
            "tls": TLSScanner(scanner_config),
            "rdap": RDAPScanner(scanner_config),
            "http": HTTPScanner(scanner_config),
        }

        for name in self.config.scanners:
            if name in scanner_map:
                self._scanners[name] = scanner_map[name]

    async def run(self) -> ScanResult:
        """Exécute le scan complet.

        Returns:
            ScanResult avec rapport et fichiers générés.
        """
        started_at = datetime.now(timezone.utc)

        try:
            # 1. Valider la cible
            target = Target.from_url(self.config.target_url, validate_dns=self.config.validate_dns)

            # 2. Exécuter les scanners en parallèle
            scanner_results, all_evidences = await self._run_scanners(target)

            # 3. Évaluer les règles
            findings = self._rules_engine.evaluate(all_evidences)

            # 4. Générer le rapport
            scan_report = ScanReport.create(
                target=target,
                scope=None,  # Scope optionnel pour futures extensions
                scanner_results=scanner_results,
                evidences=all_evidences,
                findings=findings,
                started_at=started_at,
            )

            # 5. Sauvegarder les rapports
            saved_files = {}
            if self.config.output_dir:
                saved_files = self._report_generator.save_report(
                    scan_report,
                    self.config.output_dir,
                    formats=list(self.config.output_formats),
                )

            return ScanResult(
                target=target,
                scan_report=scan_report,
                saved_files=saved_files,
                success=True,
            )

        except Exception as e:
            return ScanResult(
                target=None,  # type: ignore
                scan_report=None,  # type: ignore
                saved_files={},
                success=False,
                error=f"{type(e).__name__}: {e}",
            )

    async def _run_scanners(self, target: Target) -> tuple[list, list[Evidence]]:
        """Exécute tous les scanners configurés en parallèle."""
        all_evidences: list[Evidence] = []
        scanner_results = []

        # Créer les tâches pour exécution parallèle
        async def run_scanner(name: str, scanner: Scanner):
            result = await scanner.scan(target, None)
            scanner_results.append(result)
            all_evidences.extend(result.evidence)
            return result

        tasks = [run_scanner(name, scanner) for name, scanner in self._scanners.items()]
        await asyncio.gather(*tasks, return_exceptions=True)

        return scanner_results, all_evidences

    async def close(self) -> None:
        """Ferme les ressources (clients HTTP, etc.)."""
        for scanner in self._scanners.values():
            if hasattr(scanner, "close"):
                await scanner.close()


async def scan_target(config: ScanConfig) -> ScanResult:
    """Fonction helper pour lancer un scan simple."""
    orchestrator = ScanOrchestrator(config)
    try:
        return await orchestrator.run()
    finally:
        await orchestrator.close()