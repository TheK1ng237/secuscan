"""Couche Application - Cas d'usage et interfaces (Ports)."""

from secscan.application.ports.scanner import Scanner, ScannerResult
from secscan.application.ports.ai_provider import AIProvider, AIAnalysisResult
from secscan.application.ports.report_writer import ReportWriter
from secscan.application.ports.result_store import ResultStore
from secscan.application.use_cases.scan_target import ScanTargetUseCase
from secscan.application.use_cases.generate_report import GenerateReportUseCase

__all__ = [
    "Scanner",
    "ScannerResult",
    "AIProvider",
    "AIAnalysisResult",
    "ReportWriter",
    "ResultStore",
    "ScanTargetUseCase",
    "GenerateReportUseCase",
]