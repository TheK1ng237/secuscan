"""Interfaces (Ports) - Contrats pour l'infrastructure."""

from secscan.application.ports.scanner import Scanner, ScannerResult
from secscan.application.ports.ai_provider import AIProvider, AIAnalysisResult
from secscan.application.ports.report_writer import ReportWriter
from secscan.application.ports.result_store import ResultStore

__all__ = [
    "Scanner",
    "ScannerResult",
    "AIProvider",
    "AIAnalysisResult",
    "ReportWriter",
    "ResultStore",
]