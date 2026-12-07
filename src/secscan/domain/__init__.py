"""Modèles de domaine - Aucune dépendance d'infrastructure."""

from secscan.domain.target import Target
from secscan.domain.scope import Scope
from secscan.domain.evidence import Evidence, EvidenceValue, EvidenceSource
from secscan.domain.finding import Finding, Severity, Confidence, FindingStatus
from secscan.domain.scan_result import ScanResult, ModuleResult, ModuleStatus
from secscan.domain.severity_rules import SEVERITY_RULES

__all__ = [
    "Target",
    "Scope",
    "Evidence",
    "EvidenceValue",
    "EvidenceSource",
    "Finding",
    "Severity",
    "Confidence",
    "FindingStatus",
    "ScanResult",
    "ModuleResult",
    "ModuleStatus",
    "SEVERITY_RULES",
]