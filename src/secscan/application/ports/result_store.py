"""Interface ResultStore - Port pour la persistance des résultats."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Protocol, Optional
from pathlib import Path

from secscan.domain.scan_result import ScanResult


class ResultStore(Protocol):
    """Interface (Port) pour le stockage des résultats de scan.

    Permet de sauvegarder/charger analysis.json pour :
    - Reprise après interruption (Ctrl+C)
    - Comparaison entre scans
    - Analyse IA différée
    """

    @abstractmethod
    def save(self, scan_result: ScanResult, path: Optional[Path] = None) -> Path:
        """Sauvegarde le résultat du scan.

        Args:
            scan_result: Résultat à sauvegarder.
            path: Chemin optionnel (défaut: auto-généré dans le répertoire configuré).

        Returns:
            Chemin du fichier sauvegardé.
        """
        ...

    @abstractmethod
    def load(self, path: Path) -> ScanResult:
        """Charge un résultat de scan depuis un fichier.

        Args:
            path: Chemin du fichier analysis.json.

        Returns:
            ScanResult désérialisé.

        Raises:
            FileNotFoundError: Si le fichier n'existe pas.
            ValueError: Si le format est invalide ou schema_version incompatible.
        """
        ...

    @abstractmethod
    def list_recent(self, limit: int = 10) -> list[Path]:
        """Liste les derniers fichiers de résultats.

        Args:
            limit: Nombre max de résultats.

        Returns:
            Liste des chemins triés par date (plus récent en premier).
        """
        ...