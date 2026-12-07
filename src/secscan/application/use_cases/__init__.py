"""Cas d'usage - Orchestration métier."""

from secscan.application.use_cases.scan_target import ScanTargetUseCase
from secscan.application.use_cases.generate_report import GenerateReportUseCase

__all__ = [
    "ScanTargetUseCase",
    "GenerateReportUseCase",
]