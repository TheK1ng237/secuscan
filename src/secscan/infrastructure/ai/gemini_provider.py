"""Fournisseur IA Gemini - Adaptateur pour l'analyse optionnelle."""

from __future__ import annotations

from typing import Optional
import json
import os
from datetime import datetime, timezone
from google import genai
from google.genai import types

from secscan.domain.scan_result import ScanResult
from secscan.domain.evidence import Evidence
from secscan.application.ports.ai_provider import AIProvider, AIAnalysisResult
from secscan.infrastructure.config.settings import get_settings


class GeminiProvider:
    """Adaptateur Gemini pour l'analyse des résultats de scan.

    Utilise le SDK officiel google-genai.
    """

    def __init__(self, api_key: Optional[str] = None, model: Optional[str] = None) -> None:
        settings = get_settings()
        self._api_key = api_key or settings.gemini_api_key or os.getenv("GEMINI_API_KEY", "")
        self._model = model or settings.gemini_model or "gemini-3.8-flash"
        self._client: Optional[genai.Client] = None

    @property
    def name(self) -> str:
        return "gemini"

    @property
    def model(self) -> str:
        return self._model

    def get_data_warning(self) -> str:
        return (
            "ATTENTION : L'offre gratuite de l'API Google Gemini peut réutiliser les données envoyées "
            "et les faire relire par des humains pour l'amélioration du service. "
            "Ne lancez l'analyse IA (--ai) que si vous acceptez ce risque. "
            "Voir : https://ai.google.dev/gemini-api/terms\n"
            "Données envoyées : preuves MASQUÉES uniquement (pas de cookies, tokens, IPs privées, emails)."
        )

    def _get_client(self) -> genai.Client:
        if self._client is None:
            if not self._api_key:
                raise ValueError("GEMINI_API_KEY non configurée (variable d'env ou .env)")
            self._client = genai.Client(api_key=self._api_key)
        return self._client

    async def check_availability(self) -> bool:
        """Vérifie si l'API Gemini est accessible."""
        if not self._api_key:
            return False
        try:
            client = self._get_client()
            # Test léger : lister les modèles
            await asyncio.get_event_loop().run_in_executor(None, lambda: list(client.models.list()))
            return True
        except Exception:
            return False

    async def analyze(
        self,
        scan_result: ScanResult,
        evidence_map: dict[str, Evidence],
        **options,
    ) -> AIAnalysisResult:
        """Analyse les résultats du scan avec Gemini.

        Envoie uniquement des preuves MASQUÉES, valide les evidence_ids cités.
        """
        if not self._api_key:
            return AIAnalysisResult(
                findings_interpretation=[],
                summary="",
                risk_assessment="",
                recommendations_priority="",
                model_used=self._model,
                error="GEMINI_API_KEY non configurée",
            )

        try:
            client = self._get_client()

            # Préparer le contexte pour l'IA (preuves masquées uniquement)
            context = self._build_context(scan_result, evidence_map)

            # Prompt structuré
            prompt = self._build_prompt(context)

            # Appel API
            response = await asyncio.get_event_loop().run_in_executor(
                None,
                lambda: client.models.generate_content(
                    model=self._model,
                    contents=prompt,
                    config=types.GenerateContentConfig(
                        temperature=0.1,
                        max_output_tokens=4096,
                        response_mime_type="application/json",
                    ),
                ),
            )

            # Parser et valider la réponse
            return self._parse_response(response.text, evidence_map)

        except Exception as e:
            return AIAnalysisResult(
                findings_interpretation=[],
                summary="",
                risk_assessment="",
                recommendations_priority="",
                model_used=self._model,
                error=f"{type(e).__name__}: {e}",
            )

    def _build_context(self, scan_result: ScanResult, evidence_map: dict[str, Evidence]) -> dict:
        """Construit le contexte envoyé à l'IA (preuves masquées seulement)."""
        # Résumé des modules
        modules_summary = []
        for m in scan_result.modules:
            modules_summary.append(
                {
                    "name": m.name,
                    "status": m.status.value,
                    "duration_ms": m.duration_ms,
                    "evidence_count": len(m.evidence_ids),
                    "error": m.error,
                }
            )

            # Preuves masquées par module
        evidence_by_module = {}
        for e in scan_result.evidence:
            if e.collector not in evidence_by_module:
                evidence_by_module[e.collector] = []
            evidence_by_module[e.collector].append(
                {
                    "id": e.id,
                    "source": e.source.value,
                    "collector": e.collector,
                    "value": e.value.masked,
                    "metadata": e.metadata,
                }
            )

        # Constats (sans sévérité modifiable)
        findings_summary = []
        for f in scan_result.findings:
            findings_summary.append(
                {
                    "id": f.id,
                    "title": f.title,
                    "severity": f.severity.value,
                    "confidence": f.confidence.value,
                    "status": f.status.value,
                    "asset": f.asset,
                    "evidence_ids": list(f.evidence_ids),
                    "impact": f.impact,
                    "recommendation": f.recommendation,
                }
            )

        return {
            "target": scan_result.target.to_dict() if scan_result.target else None,
            "modules": modules_summary,
            "evidence_by_module": evidence_by_module,
            "findings": findings_summary,
            "counts_by_severity": scan_result.counts_by_severity(),
            "highest_severity": scan_result.highest_severity().value,
        }

    def _build_prompt(self, context: dict) -> str:
        """Construit le prompt pour Gemini."""
        return f"""Tu es un expert en sécurité applicative. Analyse les résultats de scan ci-dessous et fournis une interprétation en français.

RÈGLES STRICTES :
1. Tu ne CRÉES PAS de nouveaux constats. Tu n'interprètes que les constats existants.
2. Tu ne MODIFIES PAS la sévérité, la confiance, ou le statut des constats.
3. Chaque interprétation DOIT citer au moins un evidence_id EXISTANT dans les preuves fournies.
4. Tout evidence_id cité qui N'EXISTE PAS dans les preuves sera REJETÉ.
5. Marque tes interprétations comme "interprétation IA, à vérifier".
6. Réponds UNIQUEMENT en JSON valide selon le schéma ci-dessous.

CONTEXTE DU SCAN :
{json.dumps(context, ensure_ascii=False, indent=2)}

SCHÉMA DE RÉPONSE ATTENDU (JSON) :
{{
  "findings_interpretation": [
    {{
      "finding_id": "id_du_constat_existant",
      "interpretation": "Explication claire en français du risque, adaptée au lecteur non-technique. Marqué 'interprétation IA, à vérifier'.",
      "evidence_ids_cited": ["evidence_id_1", "evidence_id_2"],
      "confidence": "low|medium|high"
    }}
  ],
  "summary": "Résumé exécutif en français pour le client (3-5 phrases). Risques principaux, posture globale.",
  "risk_assessment": "Évaluation de risque globale (texte français).",
  "recommendations_priority": "Priorités d'action ordonnées (texte français).",
  "truncated": false
}}"""

    def _parse_response(self, response_text: str, evidence_map: dict[str, Evidence]) -> AIAnalysisResult:
        """Parse et valide la réponse JSON de Gemini."""
        try:
            data = json.loads(response_text)
        except json.JSONDecodeError as e:
            return AIAnalysisResult(
                findings_interpretation=[],
                summary="",
                risk_assessment="",
                recommendations_priority="",
                model_used=self._model,
                error=f"Réponse IA invalide (JSON): {e}",
            )

        # Valider chaque interprétation : evidence_ids doivent exister
        valid_interpretations = []
        for interp in data.get("findings_interpretation", []):
            finding_id = interp.get("finding_id")
            cited_ids = interp.get("evidence_ids_cited", [])

            # Vérifier que le finding existe
            finding_exists = any(f.id == finding_id for f in evidence_map.values() if hasattr(f, 'id'))
            # Note: evidence_map est Evidence, pas Finding. On vérifie les evidence_ids.
            all_evidence_exist = all(eid in evidence_map for eid in cited_ids)

            if finding_id and all_evidence_exist:
                valid_interpretations.append(
                    {
                        "finding_id": finding_id,
                        "interpretation": interp.get("interpretation", "") + " [interprétation IA, à vérifier]",
                        "evidence_ids_cited": cited_ids,
                        "confidence": interp.get("confidence", "low"),
                    }
                )
            # Sinon : on rejette silencieusement (ne pas inclure)

        return AIAnalysisResult(
            findings_interpretation=valid_interpretations,
            summary=data.get("summary", ""),
            risk_assessment=data.get("risk_assessment", ""),
            recommendations_priority=data.get("recommendations_priority", ""),
            model_used=self._model,
            truncated=data.get("truncated", False),
        )


import asyncio