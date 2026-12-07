"""Interface AIProvider - Port pour l'analyse IA optionnelle."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Protocol, Optional
from datetime import datetime, timezone

from secscan.domain.scan_result import ScanResult
from secscan.domain.evidence import Evidence


@dataclass(frozen=True, slots=True)
class AIAnalysisResult:
    """Résultat de l'analyse IA.

    Attributes:
        findings_interpretation: Interprétations IA des constats existants
                                (ne crée PAS de nouveaux constats, ne change PAS la sévérité).
                                Format: liste de {finding_id, interpretation, evidence_ids_cited, confidence}.
        summary: Résumé global en français pour le rapport Client.
        risk_assessment: Évaluation de risque globale (texte).
        recommendations_priority: Priorités d'action suggérées (texte).
        model_used: Modèle IA utilisé (ex: "gemini-3.8-flash").
        generated_at: Horodatage de génération.
        truncated: True si la réponse a été tronquée (limite tokens).
        error: Message d'erreur si l'IA a échoué (le rapport continue sans IA).
    """

    findings_interpretation: list[dict]
    summary: str
    risk_assessment: str
    recommendations_priority: str
    model_used: str
    generated_at: datetime = None  # type: ignore
    truncated: bool = False
    error: Optional[str] = None

    def __post_init__(self) -> None:
        if self.generated_at is None:
            object.__setattr__(self, "generated_at", datetime.now(timezone.utc))


class AIProvider(Protocol):
    """Interface (Port) pour un fournisseur d'analyse IA.

    L'IA ne fait qu'INTERPRÉTER des preuves existantes.
    Elle ne PEUT PAS :
    - Créer de nouveaux constats
    - Modifier la sévérité d'un constat
    - Inventer des CVE, versions, ou tests
    - Exécuter des actions
    """

    @property
    @abstractmethod
    def name(self) -> str:
        """Nom du fournisseur (ex: 'gemini')."""
        ...

    @property
    @abstractmethod
    def model(self) -> str:
        """Modèle utilisé (ex: 'gemini-3.8-flash')."""
        ...

    @abstractmethod
    async def analyze(
        self,
        scan_result: ScanResult,
        evidence_map: dict[str, Evidence],  # ID -> Evidence (masquées)
        **options,
    ) -> AIAnalysisResult:
        """Analyse les résultats du scan et produit une interprétation.

        Args:
            scan_result: Résultat complet du scan (constats, preuves, modules).
            evidence_map: Preuves indexées par ID (valeurs MASQUÉES uniquement).
            **options: Options (ex: langue, focus, etc.).

        Returns:
            AIAnalysisResult avec interprétations validées.

        Règles STRICTES :
        - Chaque interpretation DOIT citer au moins un evidence_id EXISTANT dans evidence_map.
        - Tout evidence_id cité INEXISTANT → l'élément est REJETÉ.
        - L'output est validé par Pydantic côté application.
        - En cas d'erreur (panne, quota, réponse invalide) : retourner AIAnalysisResult avec error renseigné,
          les autres champs vides. Le rapport continue SANS IA.
        """
        ...

    @abstractmethod
    async def check_availability(self) -> bool:
        """Vérifie si le fournisseur IA est disponible (clé API, quota, réseau).

        Returns:
            True si disponible, False sinon.
        """
        ...

    @abstractmethod
    def get_data_warning(self) -> str:
        """Retourne l'avertissement sur l'utilisation des données (pour affichage avant --ai).

        Returns:
            Texte d'avertissement en français.
        """
        ...