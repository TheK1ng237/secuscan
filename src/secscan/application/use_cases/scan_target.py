"""Cas d'usage : Scanner une cible."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional
from pathlib import Path
import asyncio
import signal

from secscan.domain.target import Target
from secscan.domain.scope import Scope
from secscan.domain.scan_result import ScanResult, ModuleResult, ModuleStatus
from secscan.application.ports.scanner import Scanner
from secscan.application.ports.result_store import ResultStore
from secscan.domain.evidence import Evidence


@dataclass(frozen=True, slots=True)
class ScanConfig:
    """Configuration du scan."""

    target_url: str
    scope_path: Optional[Path] = None
    enable_ai: bool = False
    concurrency: int = 5
    timeout_seconds: int = 120
    rate_limit: float = 10.0
    output_dir: Optional[Path] = None
    save_intermediate: bool = True


class ScanTargetUseCase:
    """Orchestre le scan complet d'une cible.

    Responsabilités :
    - Valider la cible (anti-SSRF)
    - Charger le périmètre (optionnel)
    - Exécuter les scanners en parallèle (avec limite de concurrence)
    - Gérer l'interruption (Ctrl+C) → résultat lisible marqué incomplet
    - Sauvegarder le résultat intermédiaire
    - Retourner ScanResult complet
    """

    def __init__(
        self,
        scanners: list[Scanner],
        result_store: ResultStore,
        config: ScanConfig,
    ) -> None:
        self.scanners = scanners
        self.result_store = result_store
        self.config = config
        self._interrupted = False
        self._started_at = datetime.now(timezone.utc)

    async def execute(self) -> ScanResult:
        """Exécute le scan complet.

        Returns:
            ScanResult avec toutes les preuves, constats, et métadonnées.

        Note:
            - Ne lève PAS d'exception en cas d'échec d'un module.
            - Un module échoué → status=FAILED, les autres continuent.
            - Ctrl+C → interrupted=True, résultat partiel sauvegardé.
        """
        # 1. Valider la cible
        target = Target.from_url(self.config.target_url)

        # 2. Charger le périmètre si fourni
        scope = None
        if self.config.scope_path:
            scope = Scope.from_file(self.config.scope_path)

        # 3. Configurer la gestion d'interruption
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(sig, self._handle_interrupt)
            except NotImplementedError:
                pass  # Windows

        # 4. Exécuter les scanners
        module_results = await self._run_scanners(target, scope)

        # 5. Construire le ScanResult
        scan_result = self._build_scan_result(target, scope, module_results)

        # 6. Sauvegarder
        if self.config.save_intermediate:
            self.result_store.save(scan_result, self.config.output_dir)

        return scan_result

    def _handle_interrupt(self) -> None:
        """Gestionnaire d'interruption (Ctrl+C)."""
        if not self._interrupted:
            self._interrupted = True
            print("\n[!] Interruption demandée - finalisation des résultats en cours...")

    async def _run_scanners(
        self,
        target: Target,
        scope: Optional[Scope],
    ) -> list[ModuleResult]:
        """Exécute tous les scanners avec contrôle de concurrence."""
        semaphore = asyncio.Semaphore(self.config.concurrency)

        async def run_one(scanner: Scanner) -> ModuleResult:
            async with semaphore:
                if self._interrupted:
                    return ModuleResult(
                        name=scanner.name,
                        status=ModuleStatus.SKIPPED,
                        duration_ms=0,
                        error="Interrompu par l'utilisateur",
                        started_at=datetime.now(timezone.utc),
                        completed_at=datetime.now(timezone.utc),
                    )

                try:
                    # Timeout global par scanner
                    result = await asyncio.wait_for(
                        scanner.scan(target, scope),
                        timeout=self.config.timeout_seconds,
                    )
                    return ModuleResult(
                        name=result.module_name,
                        status=result.status,
                        duration_ms=result.duration_ms,
                        error=result.error,
                        tool_version=result.tool_version,
                        evidence_ids=result.evidence_ids,
                        started_at=datetime.now(timezone.utc),  # approximatif
                        completed_at=datetime.now(timezone.utc),
                    )
                except asyncio.TimeoutError:
                    return ModuleResult(
                        name=scanner.name,
                        status=ModuleStatus.FAILED,
                        duration_ms=self.config.timeout_seconds * 1000,
                        error=f"Timeout ({self.config.timeout_seconds}s)",
                        started_at=datetime.now(timezone.utc),
                        completed_at=datetime.now(timezone.utc),
                    )
                except Exception as e:
                    return ModuleResult(
                        name=scanner.name,
                        status=ModuleStatus.FAILED,
                        duration_ms=0,
                        error=f"Erreur inattendue: {type(e).__name__}: {e}",
                        started_at=datetime.now(timezone.utc),
                        completed_at=datetime.now(timezone.utc),
                    )

        # Lancer tous les scanners
        tasks = [run_one(s) for s in self.scanners]
        results = await asyncio.gather(*tasks, return_exceptions=True)

        # Gérer les exceptions non capturées
        module_results = []
        for i, result in enumerate(results):
            if isinstance(result, Exception):
                module_results.append(
                    ModuleResult(
                        name=self.scanners[i].name,
                        status=ModuleStatus.FAILED,
                        duration_ms=0,
                        error=f"Exception non gérée: {type(result).__name__}: {result}",
                        started_at=datetime.now(timezone.utc),
                        completed_at=datetime.now(timezone.utc),
                    )
                )
            else:
                module_results.append(result)

        return module_results

    def _build_scan_result(
        self,
        target: Target,
        scope: Optional[Scope],
        module_results: list[ModuleResult],
    ) -> ScanResult:
        """Construit le ScanResult final à partir des résultats des modules."""
        # Aplatir toutes les preuves
        all_evidence: list[Evidence] = []
        all_evidence_ids: set[str] = set()

        for mr in module_results:
            # Note: les preuves sont récupérées via le result_store ou repassées
            # Pour l'instant, on marque les IDs ; les preuves complètes sont dans ScannerResult
            pass

        # Les preuves complètes seront récupérées depuis les ScannerResult
        # Cette méthode est simplifiée ; l'implémentation réelle collectera les preuves
        # depuis les résultats des scanners.

        completed_at = None if self._interrupted else datetime.now(timezone.utc)

        return ScanResult(
            target=target,
            scope=scope,
            modules=tuple(module_results),
            evidence=tuple(),  # Rempli par l'appelant avec les preuves réelles
            findings=tuple(),  # Rempli par la phase 4 (règles de sévérité)
            started_at=self._started_at,
            completed_at=completed_at,
            interrupted=self._interrupted,
        )