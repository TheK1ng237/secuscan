"""Stockage des résultats - Fichiers JSON sur disque."""

from __future__ import annotations

from pathlib import Path
from typing import Optional
import json
import glob
from datetime import datetime, timezone

from secscan.domain.scan_result import ScanResult, SCHEMA_VERSION
from secscan.application.ports.result_store import ResultStore
from secscan.infrastructure.config.settings import get_settings
from secscan.domain.target import Target
from secscan.domain.scope import Scope
from secscan.domain.evidence import Evidence, EvidenceSource, EvidenceValue
from secscan.domain.finding import Finding, Severity, Confidence, FindingStatus
from secscan.domain.scan_result import ModuleResult, ModuleStatus


class FileResultStore:
    """Stocke les résultats de scan dans des fichiers JSON."""

    def __init__(self, base_dir: Optional[Path] = None) -> None:
        settings = get_settings()
        self._base_dir = base_dir or settings.reports_dir
        self._base_dir.mkdir(parents=True, exist_ok=True)

    def save(self, scan_result: ScanResult, path: Optional[Path] = None) -> Path:
        """Sauvegarde le résultat du scan."""
        if path is None:
            timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
            target_host = scan_result.target.host if scan_result.target else "unknown"
            filename = f"analysis_{target_host}_{timestamp}.json"
            path = self._base_dir / filename

        path.parent.mkdir(parents=True, exist_ok=True)

        data = scan_result.to_dict(include_raw_evidence=False)
        path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")

        # Permissions restreintes
        try:
            path.chmod(0o600)
        except Exception:
            pass

        return path

    def load(self, path: Path) -> ScanResult:
        """Charge un résultat de scan depuis un fichier."""
        if not path.exists():
            raise FileNotFoundError(f"Fichier introuvable: {path}")

        data = json.loads(path.read_text(encoding="utf-8"))

        # Vérifier schema_version
        schema_version = data.get("schema_version", "0.0.0")
        if schema_version != SCHEMA_VERSION:
            # Accepter mais avertir - migration future si nécessaire
            pass

        # Reconstruire les objets de domaine
        target = self._deserialize_target(data.get("target"))
        scope = self._deserialize_scope(data.get("scope"))
        modules = [self._deserialize_module(m) for m in data.get("modules", [])]
        evidence = [self._deserialize_evidence(e) for e in data.get("evidence", [])]
        findings = [self._deserialize_finding(f) for f in data.get("findings", [])]

        started_at = datetime.fromisoformat(data["started_at"].replace("Z", "+00:00"))
        completed_at = None
        if data.get("completed_at"):
            completed_at = datetime.fromisoformat(data["completed_at"].replace("Z", "+00:00"))

        return ScanResult(
            schema_version=schema_version,
            target=target,
            scope=scope,
            modules=tuple(modules),
            evidence=tuple(evidence),
            findings=tuple(findings),
            started_at=started_at,
            completed_at=completed_at,
            interrupted=data.get("interrupted", False),
            ai_analysis=data.get("ai_analysis"),
        )

    def list_recent(self, limit: int = 10) -> list[Path]:
        """Liste les derniers fichiers de résultats."""
        pattern = str(self._base_dir / "analysis_*.json")
        files = glob.glob(pattern)
        files.sort(key=lambda f: Path(f).stat().st_mtime, reverse=True)
        return [Path(f) for f in files[:limit]]

    def _deserialize_target(self, data: Optional[dict]) -> Optional[Target]:
        if not data:
            return None
        # Target est un dataclass, reconstruire directement
        from secscan.domain.target import Target
        return Target(
            url=data["url"],
            host=data["host"],
            port=data["port"],
            scheme=data["scheme"],
            is_ip=data["is_ip"],
            validated_at=datetime.fromisoformat(data["validated_at"].replace("Z", "+00:00")),
        )

    def _deserialize_scope(self, data: Optional[dict]) -> Optional[Scope]:
        if not data:
            return None
        from secscan.domain.scope import Scope
        return Scope(
            target=data["target"],
            allow_active=data["allow_active"],
            dns_txt_token=data.get("dns_txt_token"),
            subdomains=tuple(data.get("subdomains", [])),
            dns_txt_verified=data.get("dns_txt_verified", False),
            loaded_at=datetime.fromisoformat(data["loaded_at"].replace("Z", "+00:00")),
        )

    def _deserialize_module(self, data: dict) -> ModuleResult:
        return ModuleResult(
            name=data["name"],
            status=ModuleStatus(data["status"]),
            duration_ms=data["duration_ms"],
            error=data.get("error"),
            tool_version=data.get("tool_version"),
            evidence_ids=tuple(data.get("evidence_ids", [])),
            started_at=datetime.fromisoformat(data["started_at"].replace("Z", "+00:00")),
            completed_at=datetime.fromisoformat(data["completed_at"].replace("Z", "+00:00")),
        )

    def _deserialize_evidence(self, data: dict) -> Evidence:
        source = EvidenceSource(data["source"])
        value_data = data["value"]
        evidence_value = EvidenceValue(
            raw=value_data.get("raw", "") if isinstance(value_data, dict) else "",
            masked=value_data.get("masked", "") if isinstance(value_data, dict) else str(value_data),
            is_sensitive=value_data.get("is_sensitive", False) if isinstance(value_data, dict) else False,
        )

        observed_at = datetime.fromisoformat(data["observed_at"].replace("Z", "+00:00"))

        return Evidence(
            id=data["id"],
            source=source,
            collector=data["collector"],
            observed_at=observed_at,
            value=evidence_value,
            fingerprint=data["fingerprint"],
            metadata=data.get("metadata", {}),
        )

    def _deserialize_finding(self, data: dict) -> Finding:
        return Finding(
            id=data["id"],
            title=data["title"],
            severity=Severity(data["severity"]),
            confidence=Confidence(data["confidence"]),
            status=FindingStatus(data["status"]),
            asset=data["asset"],
            evidence_ids=tuple(data.get("evidence_ids", [])),
            impact=data["impact"],
            recommendation=data["recommendation"],
            references=tuple(data.get("references", [])),
            code_location=data.get("code_location"),
            created_at=datetime.fromisoformat(data["created_at"].replace("Z", "+00:00")),
        )