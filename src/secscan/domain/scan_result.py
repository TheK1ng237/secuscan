"""Modèle ScanResult - Résultat complet d'un scan avec version de schéma."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Optional
import json

from pydantic import BaseModel, Field, field_validator

from secscan.domain.target import Target
from secscan.domain.scope import Scope
from secscan.domain.evidence import Evidence, EvidenceSource
from secscan.domain.finding import Finding, Severity


# Version du schéma de analysis.json - INCrémenter si changement breaking
SCHEMA_VERSION = "0.1.0"


class ModuleStatus(str, Enum):
    """Statut d'exécution d'un module collecteur."""

    SUCCESS = "success"  # Terminé normalement avec résultats
    PARTIAL = "partial"  # Terminé avec résultats partiels (certains échecs)
    FAILED = "failed"  # Échec complet (erreur, timeout, etc.)
    SKIPPED = "skipped"  # Non exécuté (ex: hors périmètre, désactivé)


@dataclass(frozen=True, slots=True)
class ModuleResult:
    """Résultat d'un module collecteur individuel.

    Attributes:
        name: Nom du module (ex: "rdap", "dns", "http", "tls").
        status: Statut d'exécution.
        duration_ms: Durée d'exécution en millisecondes.
        error: Message d'erreur si status != SUCCESS.
        tool_version: Version de l'outil/bibliothèque utilisé.
        evidence_ids: IDs des preuves générées par ce module.
        started_at: Début d'exécution.
        completed_at: Fin d'exécution.
    """

    name: str
    status: ModuleStatus
    duration_ms: int
    error: Optional[str] = None
    tool_version: Optional[str] = None
    evidence_ids: tuple[str, ...] = field(default_factory=tuple)
    started_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    completed_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def to_dict(self) -> dict:
        """Sérialisation pour JSON."""
        return {
            "name": self.name,
            "status": self.status.value,
            "duration_ms": self.duration_ms,
            "error": self.error,
            "tool_version": self.tool_version,
            "evidence_ids": list(self.evidence_ids),
            "started_at": self.started_at.isoformat(),
            "completed_at": self.completed_at.isoformat(),
        }

    @property
    def is_successful(self) -> bool:
        """True si le module a produit des résultats exploitables."""
        return self.status in (ModuleStatus.SUCCESS, ModuleStatus.PARTIAL)


@dataclass(frozen=True, slots=True)
class ScanResult:
    """Résultat complet d'un scan.

    Contient la cible, le périmètre, toutes les preuves, tous les constats,
    et les métadonnées d'exécution. Sérialisé en analysis.json.

    Attributes:
        schema_version: Version du schéma (pour compatibilité future).
        target: Cible audité.
        scope: Périmètre utilisé (peut être minimal si passif seulement).
        modules: Résultats par module collecteur.
        evidence: Toutes les preuves collectées (indexées par ID).
        findings: Tous les constats détectés.
        started_at: Début du scan global.
        completed_at: Fin du scan global (None si en cours/interrompu).
        interrupted: True si Ctrl+C ou erreur fatale.
        ai_analysis: Résultats de l'analyse IA optionnelle (séparé pour traçabilité).
    """

    schema_version: str = SCHEMA_VERSION
    target: Target = None  # type: ignore
    scope: Optional[Scope] = None
    modules: tuple[ModuleResult, ...] = field(default_factory=tuple)
    evidence: tuple[Evidence, ...] = field(default_factory=tuple)
    findings: tuple[Finding, ...] = field(default_factory=tuple)
    started_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    completed_at: Optional[datetime] = None
    interrupted: bool = False
    ai_analysis: Optional[dict] = None

    def __post_init__(self) -> None:
        if self.target is None:
            raise ValueError("target est requis")

    def to_dict(self, include_raw_evidence: bool = False) -> dict:
        """Sérialisation complète pour JSON (analysis.json).

        Args:
            include_raw_evidence: Si True, inclut les valeurs brutes des preuves
                                  (ATTENTION: données sensibles). Défaut: False.
        """
        return {
            "schema_version": self.schema_version,
            "target": self.target.to_dict() if self.target else None,
            "scope": self.scope.to_dict() if self.scope else None,
            "modules": [m.to_dict() for m in self.modules],
            "evidence": [e.to_dict(include_raw=include_raw_evidence) for e in self.evidence],
            "findings": [f.to_dict() for f in self.findings],
            "started_at": self.started_at.isoformat(),
            "completed_at": self.completed_at.isoformat() if self.completed_at else None,
            "interrupted": self.interrupted,
            "ai_analysis": self.ai_analysis,
        }

    def to_json(self, include_raw_evidence: bool = False, indent: int = 2) -> str:
        """Sérialisation JSON directe."""
        return json.dumps(self.to_dict(include_raw_evidence), indent=indent, ensure_ascii=False)

    def get_evidence_by_id(self, evidence_id: str) -> Optional[Evidence]:
        """Récupère une preuve par son ID."""
        for ev in self.evidence:
            if ev.id == evidence_id:
                return ev
        return None

    def get_findings_by_severity(self, min_severity: Severity = Severity.INFO) -> list[Finding]:
        """Filtre les constats par sévérité minimum."""
        return [f for f in self.findings if f.severity.weight >= min_severity.weight]

    def get_findings_by_asset(self, asset: str) -> list[Finding]:
        """Filtre les constats par actif."""
        return [
            f for f in self.findings
            if getattr(f, "asset", None) == asset
            or f.metadata.get("asset") == asset
        ]

    def highest_severity(self) -> Severity:
        """Retourne la sévérité maximale parmi les constats."""
        if not self.findings:
            return Severity.INFO
        return max((f.severity for f in self.findings), key=lambda s: s.weight)

    def counts_by_severity(self) -> dict[str, int]:
        """Compte les constats par sévérité."""
        counts = {s.value: 0 for s in Severity}
        for f in self.findings:
            counts[f.severity.value] += 1
        return counts

    def is_complete(self) -> bool:
        """True si le scan s'est terminé normalement (pas interrompu, tous modules réussis/skippés)."""
        if self.interrupted:
            return False
        if self.completed_at is None:
            return False
        return all(m.status != ModuleStatus.FAILED for m in self.modules)

    @classmethod
    def create_incomplete(cls, target: Target, started_at: datetime, reason: str) -> ScanResult:
        """Crée un ScanResult marqué incomplet (pour Ctrl+C ou erreur fatale).

        Args:
            target: Cible du scan.
            started_at: Début du scan.
            reason: Raison de l'interruption.

        Returns:
            ScanResult avec interrupted=True et module 'system' FAILED.
        """
        system_module = ModuleResult(
            name="system",
            status=ModuleStatus.FAILED,
            duration_ms=0,
            error=reason,
            started_at=started_at,
            completed_at=datetime.now(timezone.utc),
        )
        return cls(
            target=target,
            modules=(system_module,),
            interrupted=True,
            completed_at=datetime.now(timezone.utc),
        )