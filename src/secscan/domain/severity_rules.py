"""Règles de sévérité déterministes - Exportées pour les tests.

Ce module réexporte SEVERITY_RULES et les fonctions utilitaires
depuis finding.py pour éviter les imports circulaires.
"""

from secscan.domain.finding import (
    SEVERITY_RULES,
    get_severity_rule,
    create_finding_from_rule,
    Finding,
    Severity,
    Confidence,
    FindingStatus,
)

__all__ = [
    "SEVERITY_RULES",
    "get_severity_rule",
    "create_finding_from_rule",
    "Finding",
    "Severity",
    "Confidence",
    "FindingStatus",
]