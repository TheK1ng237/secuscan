"""secscan - Outil d'audit de sécurité passif pour applications web."""

__version__ = "0.1.1"
__author__ = "Votre Nom"
__license__ = "Apache-2.0 WITH Commons-Clause-1.0"

# Exports principaux
from secscan.domain.target import Target, ValidationError
from secscan.domain.evidence import Evidence, EvidenceValue, EvidenceSource
from secscan.domain.severity import Rule, Severity, DEFAULT_RULES
from secscan.domain.finding import Finding, FindingSummary
from secscan.domain.scan_result import ScanResult, ModuleResult, ModuleStatus
from secscan.application.orchestrator import ScanConfig, ScanOrchestrator, scan_target
from secscan.application.rules_engine import RulesEngine, RulesEngineConfig
from secscan.application.report_generator import ScanReport, ReportGenerator

__all__ = [
    "Target",
    "ValidationError",
    "Evidence",
    "EvidenceValue",
    "EvidenceSource",
    "Rule",
    "Severity",
    "DEFAULT_RULES",
    "Finding",
    "FindingSummary",
    "ScanResult",
    "ModuleResult",
    "ModuleStatus",
    "ScanConfig",
    "ScanOrchestrator",
    "scan_target",
    "RulesEngine",
    "RulesEngineConfig",
    "ScanReport",
    "ReportGenerator",
]