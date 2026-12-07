"""Interface Scanner - Port pour les collecteurs de preuves."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Protocol, Optional
from datetime import datetime, timezone

from secscan.domain.target import Target
from secscan.domain.scope import Scope
from secscan.domain.evidence import Evidence
from secscan.domain.scan_result import ModuleResult, ModuleStatus


@dataclass(frozen=True, slots=True)
class ScannerResult:
    """Résultat d'un scanner.

    Attributes:
        module_name: Nom du module (ex: "rdap", "dns", "http", "tls").
        evidence: Preuves collectées.
        status: Statut d'exécution.
        duration_ms: Durée en millisecondes.
        error: Message d'erreur si échec.
        tool_version: Version de l'outil/bibliothèque.
    """

    module_name: str
    evidence: tuple[Evidence, ...]
    status: ModuleStatus
    duration_ms: int
    error: Optional[str] = None
    tool_version: Optional[str] = None

    @property
    def evidence_ids(self) -> tuple[str, ...]:
        """IDs des preuves collectées."""
        return tuple(e.id for e in self.evidence)

    def to_dict(self) -> dict:
        return {
            "module_name": self.module_name,
            "evidence": [e.to_dict() for e in self.evidence],
            "status": self.status.value,
            "duration_ms": self.duration_ms,
            "error": self.error,
            "tool_version": self.tool_version,
            "evidence_ids": list(self.evidence_ids),
        }


class Scanner(Protocol):
    """Interface (Port) pour un collecteur de preuves.

    Chaque implémentation (RDAP, DNS, HTTP, TLS) doit implémenter cette interface.
    L'assemblage se fait dans la couche presentation (CLI).
    """

    @property
    @abstractmethod
    def name(self) -> str:
        """Nom unique du scanner (ex: 'rdap', 'dns', 'http', 'tls')."""
        ...

    @property
    @abstractmethod
    def version(self) -> str:
        """Version de l'outil/bibliothèque sous-jacente."""
        ...

    @abstractmethod
    async def scan(
        self,
        target: Target,
        scope: Optional[Scope] = None,
        **options,
    ) -> ScannerResult:
        """Exécute la collecte de preuves sur la cible.

        Args:
            target: Cible validée.
            scope: Périmètre optionnel (pour tests actifs futurs).
            **options: Options spécifiques au scanner (timeout, etc.).

        Returns:
            ScannerResult avec preuves, statut, durée.

        Note:
            - Ne doit JAMAIS lever d'exception : capturer et retourner status=FAILED.
            - Doit respecter les timeouts et limites de débit.
            - Doit masquer les données sensibles DÈS LA COLLECTE (via EvidenceValue.create).
        """
        ...

    @abstractmethod
    async def check_availability(self) -> bool:
        """Vérifie si le scanner est disponible (dépendances, binaires, réseau).

        Returns:
            True si le scanner peut s'exécuter, False sinon.
        """
        ...