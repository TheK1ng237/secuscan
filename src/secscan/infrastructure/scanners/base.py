"""Classe de base pour les scanners - Fonctionnalités communes."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional
import time
import asyncio

from secscan.domain.target import Target
from secscan.domain.scope import Scope
from secscan.domain.evidence import Evidence, EvidenceSource
from secscan.application.ports.scanner import Scanner, ScannerResult, ModuleStatus
from secscan.infrastructure.security.rate_limiter import TokenBucketRateLimiter
from secscan.infrastructure.security.masking import EnhancedMasking, DEFAULT_MASKING


@dataclass(frozen=True, slots=True)
class BaseScannerConfig:
    """Configuration de base pour un scanner."""

    timeout_seconds: int = 30
    max_retries: int = 1
    rate_limit: float = 10.0  # req/s
    rate_burst: int = 5
    user_agent: str = "secscan/0.1.0 (+https://github.com/example/secscan)"


class BaseScanner(ABC):
    """Classe de base pour tous les scanners.

    Fournit :
    - Mesure de durée
    - Gestion d'erreurs uniformisée
    - Rate limiting Token Bucket
    - Masquage avancé des preuves
    - Création d'Evidence standardisée
    """

    def __init__(self, config: Optional[BaseScannerConfig] = None) -> None:
        self._config = config or BaseScannerConfig()
        self._rate_limiter = TokenBucketRateLimiter(
            rate=self._config.rate_limit,
            burst=self._config.rate_burst,
        )
        self._masking = DEFAULT_MASKING

    @property
    @abstractmethod
    def name(self) -> str:
        """Nom unique du scanner."""
        ...

    @property
    @abstractmethod
    def version(self) -> str:
        """Version de l'outil/bibliothèque."""
        ...

    @abstractmethod
    async def _do_scan(self, target: Target, scope: Optional[Scope]) -> list[Evidence]:
        """Logique de scan spécifique à implémenter.

        Args:
            target: Cible validée.
            scope: Périmètre optionnel.

        Returns:
            Liste des preuves collectées.

        Raises:
            Exception: Toute exception est capturée par scan().
        """
        ...

    async def scan(self, target: Target, scope: Optional[Scope] = None, **options) -> ScannerResult:
        """Exécute le scan avec gestion d'erreurs, timing et rate limiting.

        Ne lève PAS d'exception - retourne ScannerResult avec status approprié.
        """
        started_at = datetime.now(timezone.utc)
        start_time = time.perf_counter()

        try:
            # Rate limiting Token Bucket
            await self._rate_limiter.acquire()

            # Exécuter le scan spécifique
            evidence = await self._do_scan(target, scope)

            duration_ms = int((time.perf_counter() - start_time) * 1000)

            return ScannerResult(
                module_name=self.name,
                evidence=tuple(evidence),
                status=ModuleStatus.SUCCESS if evidence else ModuleStatus.PARTIAL,
                duration_ms=duration_ms,
                tool_version=self.version,
            )

        except asyncio.TimeoutError:
            duration_ms = int((time.perf_counter() - start_time) * 1000)
            return ScannerResult(
                module_name=self.name,
                evidence=tuple(),
                status=ModuleStatus.FAILED,
                duration_ms=duration_ms,
                error=f"Timeout ({self._config.timeout_seconds}s)",
                tool_version=self.version,
            )
        except Exception as e:
            duration_ms = int((time.perf_counter() - start_time) * 1000)
            return ScannerResult(
                module_name=self.name,
                evidence=tuple(),
                status=ModuleStatus.FAILED,
                duration_ms=duration_ms,
                error=f"{type(e).__name__}: {e}",
                tool_version=self.version,
            )

    async def check_availability(self) -> bool:
        """Vérifie la disponibilité par défaut (toujours True pour les scanners passifs)."""
        return True

    def _create_evidence(
        self,
        source: EvidenceSource,
        collector: str,
        raw_value: str,
        metadata: Optional[dict] = None,
    ) -> Evidence:
        """Crée une Evidence standardisée avec masquage avancé."""
        # Le masquage est maintenant fait dans EvidenceValue.create
        # Mais on peut ajouter un masquage JSON contextuel ici
        return Evidence.create(
            source=source,
            collector=collector,
            raw_value=raw_value,
            metadata=metadata,
        )

    def _create_evidence_from_dict(
        self,
        source: EvidenceSource,
        collector: str,
        data: dict,
        metadata: Optional[dict] = None,
    ) -> Evidence:
        """Crée une Evidence depuis un dictionnaire avec masquage JSON contextuel."""
        import json
        # Masquer les valeurs sensibles dans le JSON avant sérialisation
        masked_data, _, _ = self._masking.mask_json(
            json.dumps(data, ensure_ascii=False, sort_keys=True),
            source.value,
        )
        return self._create_evidence(source, collector, masked_data, metadata)