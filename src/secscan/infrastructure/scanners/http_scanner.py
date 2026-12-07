"""Scanner HTTP - Collecte en-têtes de sécurité, cookies, redirections, technologies."""

from __future__ import annotations

from typing import Optional
import httpx
import json
from datetime import datetime, timezone
from urllib.parse import urljoin

from secscan.domain.target import Target
from secscan.domain.scope import Scope
from secscan.domain.evidence import Evidence, EvidenceSource
from secscan.infrastructure.scanners.base import BaseScanner, BaseScannerConfig
from secscan.infrastructure.security.redirect_validator import RedirectValidator


class HTTPScanner(BaseScanner):
    """Scanner HTTP passif - Analyse les en-têtes de sécurité, cookies, redirections."""

    def __init__(self, config: Optional[BaseScannerConfig] = None) -> None:
        super().__init__(config)
        self._client: Optional[httpx.AsyncClient] = None
        self._redirect_validator = RedirectValidator()

    @property
    def name(self) -> str:
        return "http"

    @property
    def version(self) -> str:
        try:
            import httpx as _httpx
            return f"httpx/{_httpx.__version__}"
        except Exception:
            return "httpx/unknown"

    async def _get_client(self) -> httpx.AsyncClient:
        """Client HTTP avec suivi des redirections et validation anti-SSRF."""
        if self._client is None or self._client.is_closed:
            self._client = httpx.AsyncClient(
                timeout=httpx.Timeout(self._config.timeout_seconds),
                headers={"User-Agent": self._config.user_agent},
                follow_redirects=True,
                max_redirects=10,
                # Pas de verify=False : on valide les certificats
            )
        return self._client

    async def _do_scan(self, target: Target, scope: Optional[Scope]) -> list[Evidence]:
        """Collecte les informations HTTP/HTTPS."""
        evidence_list: list[Evidence] = []

        # Construire l'URL de base
        base_url = f"{target.scheme}://{target.host}"
        if target.port not in (80, 443):
            base_url += f":{target.port}"

        try:
            client = await self._get_client()

            # Requête GET sur la racine
            response = await client.get(base_url)

            # 1. Chaîne de redirection + validation anti-SSRF
            redirect_chain = self._extract_redirect_chain(response)

            # Valider la chaîne de redirection
            try:
                validated_redirects = self._redirect_validator.validate_redirect_chain(redirect_chain)
                redirect_errors = [r.error for r in validated_redirects if r.error]
                if redirect_errors:
                    # Enregistrer les erreurs de redirection comme preuves
                    evidence_list.append(
                        self._create_evidence(
                            source=EvidenceSource.HTTP,
                            collector="http_redirect_errors",
                            raw_value=json.dumps({"errors": redirect_errors}, ensure_ascii=False),
                            metadata={"error_count": len(redirect_errors)},
                        )
                    )
            except Exception as e:
                evidence_list.append(
                    self._create_evidence(
                        source=EvidenceSource.HTTP,
                        collector="http_redirect_validation_error",
                        raw_value=json.dumps({"error": str(e)}, ensure_ascii=False),
                        metadata={},
                    )
                )

            evidence_list.append(
                self._create_evidence(
                    source=EvidenceSource.HTTP,
                    collector="http_redirects",
                    raw_value=json.dumps({
                        "url": base_url,
                        "redirect_count": len(response.history),
                        "redirects": redirect_chain,
                    }, ensure_ascii=False),
                    metadata={"final_url": str(response.url), "redirect_count": len(redirect_chain)},
                )
            )

            # 2. En-têtes de réponse (tous)
            headers_dict = dict(response.headers)
            evidence_list.append(
                self._create_evidence(
                    source=EvidenceSource.HTTP,
                    collector="http_headers",
                    raw_value=json.dumps({"url": str(response.url), "headers": headers_dict}, ensure_ascii=False),
                    metadata={"url": str(response.url), "header_count": len(headers_dict)},
                )
            )

            # 3. En-têtes de sécurité spécifiques
            security_headers = self._extract_security_headers(response.headers)
            for header_name, header_value in security_headers.items():
                evidence_list.append(
                    self._create_evidence(
                        source=EvidenceSource.HTTP,
                        collector=f"http_header_{header_name.lower().replace('-', '_')}",
                        raw_value=json.dumps(
                            {"url": str(response.url), "header": header_name, "value": header_value},
                            ensure_ascii=False,
                        ),
                        metadata={"url": str(response.url), "header": header_name},
                    )
                )

            # 4. Cookies (Set-Cookie)
            cookies = self._extract_cookies(response.headers)
            if cookies:
                evidence_list.append(
                    self._create_evidence(
                        source=EvidenceSource.HTTP,
                        collector="http_cookies",
                        raw_value=json.dumps({"url": str(response.url), "cookies": cookies}, ensure_ascii=False),
                        metadata={"url": str(response.url), "cookie_count": len(cookies)},
                    )
                )

            # 5. Divulgation de technologies
            tech_info = self._detect_technologies(response.headers, response.text)
            if tech_info:
                evidence_list.append(
                    self._create_evidence(
                        source=EvidenceSource.HTTP,
                        collector="http_technology",
                        raw_value=json.dumps({"url": str(response.url), "technologies": tech_info}, ensure_ascii=False),
                        metadata={"url": str(response.url), "tech_count": len(tech_info)},
                    )
                )

            # 6. security.txt
            security_txt = await self._fetch_security_txt(client, base_url)
            if security_txt:
                evidence_list.append(
                    self._create_evidence(
                        source=EvidenceSource.HTTP,
                        collector="http_security_txt",
                        raw_value=json.dumps({"url": security_txt["url"], "content": security_txt["content"]}, ensure_ascii=False),
                        metadata={"url": security_txt["url"], "found": True},
                    )
                )

            # 7. Corps de réponse (tronqué pour preuves)
            body_preview = response.text[:5000] if response.text else ""
            evidence_list.append(
                self._create_evidence(
                    source=EvidenceSource.HTTP,
                    collector="http_body_preview",
                    raw_value=json.dumps({"url": str(response.url), "body_preview": body_preview}, ensure_ascii=False),
                    metadata={"url": str(response.url), "body_length": len(response.text) if response.text else 0},
                )
            )

        except httpx.TimeoutException:
            evidence_list.append(
                self._create_evidence(
                    source=EvidenceSource.HTTP,
                    collector="http_error",
                    raw_value=json.dumps({"url": base_url, "error": "timeout"}, ensure_ascii=False),
                    metadata={"error": "timeout"},
                )
            )
        except httpx.ConnectError as e:
            evidence_list.append(
                self._create_evidence(
                    source=EvidenceSource.HTTP,
                    collector="http_error",
                    raw_value=json.dumps({"url": base_url, "error": "connection_error"}, ensure_ascii=False),
                    metadata={"error": "connection_error"},
                )
            )
        except httpx.TooManyRedirects:
            evidence_list.append(
                self._create_evidence(
                    source=EvidenceSource.HTTP,
                    collector="http_error",
                    raw_value=json.dumps({"url": base_url, "error": "too_many_redirects"}, ensure_ascii=False),
                    metadata={"error": "too_many_redirects"},
                )
            )
        except Exception as e:
            evidence_list.append(
                self._create_evidence(
                    source=EvidenceSource.HTTP,
                    collector="http_error",
                    raw_value=json.dumps({"url": base_url, "error": f"{type(e).__name__}: {e}"}, ensure_ascii=False),
                    metadata={"error": f"{type(e).__name__}"},
                )
            )

        return evidence_list

    def _extract_redirect_chain(self, response: httpx.Response) -> list[dict]:
        """Extrait la chaîne de redirection."""
        chain = []
        for resp in response.history:
            chain.append(
                {
                    "url": str(resp.url),
                    "status_code": resp.status_code,
                    "headers": dict(resp.headers),
                }
            )
        # Ajouter la réponse finale
        chain.append(
            {
                "url": str(response.url),
                "status_code": response.status_code,
                "headers": dict(response.headers),
            }
        )
        return chain

    def _extract_security_headers(self, headers: httpx.Headers) -> dict[str, str]:
        """Extrait les en-têtes de sécurité pertinents."""
        security_headers = {}
        header_mapping = {
            "strict-transport-security": "HSTS",
            "content-security-policy": "CSP",
            "content-security-policy-report-only": "CSP-Report-Only",
            "x-content-type-options": "X-Content-Type-Options",
            "x-frame-options": "X-Frame-Options",
            "referrer-policy": "Referrer-Policy",
            "permissions-policy": "Permissions-Policy",
            "cross-origin-opener-policy": "COOP",
            "cross-origin-embedder-policy": "COEP",
            "cross-origin-resource-policy": "CORP",
            "access-control-allow-origin": "CORS-Allow-Origin",
            "access-control-allow-credentials": "CORS-Allow-Credentials",
            "access-control-allow-methods": "CORS-Allow-Methods",
            "access-control-allow-headers": "CORS-Allow-Headers",
        }

        for header_key, header_name in header_mapping.items():
            value = headers.get(header_key)
            if value:
                security_headers[header_name] = value

        return security_headers

    def _extract_cookies(self, headers: httpx.Headers) -> list[dict]:
        """Extrait et parse les cookies Set-Cookie."""
        cookies = []
        if hasattr(headers, "get_list"):
            set_cookie_headers = headers.get_list("set-cookie")
        elif isinstance(headers, dict):
            set_cookie_header = headers.get("set-cookie")
            set_cookie_headers = [set_cookie_header] if set_cookie_header else []
        else:
            set_cookie_headers = []
        for cookie_header in set_cookie_headers:
            # Parse basique : name=value; attributes
            parts = cookie_header.split(";")
            name_value = parts[0].strip()
            if "=" in name_value:
                name, value = name_value.split("=", 1)
                attrs = [p.strip().lower() for p in parts[1:]]
                cookies.append(
                    {
                        "name": name,
                        "value": value,  # Sera masqué par EvidenceValue
                        "secure": "secure" in attrs,
                        "httponly": "httponly" in attrs,
                        "samesite": next((a.split("=")[1] for a in attrs if a.startswith("samesite=")), None),
                        "domain": next((a.split("=")[1] for a in attrs if a.startswith("domain=")), None),
                        "path": next((a.split("=")[1] for a in attrs if a.startswith("path=")), "/"),
                    }
                )
        return cookies

    def _detect_technologies(self, headers: httpx.Headers, body: str) -> list[dict]:
        """Détecte les technologies (serveur, framework, CMS)."""
        technologies = []

        # Server header
        server = headers.get("server")
        if server:
            technologies.append({"type": "server", "name": server, "source": "header"})

        # X-Powered-By
        powered_by = headers.get("x-powered-by")
        if powered_by:
            technologies.append({"type": "framework", "name": powered_by, "source": "header"})

        # Headers spécifiques
        for header in ["x-generator", "x-drupal-cache", "x-varnish", "via", "x-amz-cf-id", "cf-ray"]:
            value = headers.get(header)
            if value:
                technologies.append({"type": "infrastructure", "name": f"{header}: {value}", "source": "header"})

        # Indices dans le body (générateurs, meta tags)
        if body:
            body_lower = body.lower()
            if "wp-content" in body_lower or "wordpress" in body_lower:
                technologies.append({"type": "cms", "name": "WordPress", "source": "body"})
            if "drupal" in body_lower:
                technologies.append({"type": "cms", "name": "Drupal", "source": "body"})
            if "joomla" in body_lower:
                technologies.append({"type": "cms", "name": "Joomla", "source": "body"})
            if "laravel" in body_lower:
                technologies.append({"type": "framework", "name": "Laravel", "source": "body"})
            if "django" in body_lower:
                technologies.append({"type": "framework", "name": "Django", "source": "body"})
            if "react" in body_lower:
                technologies.append({"type": "frontend", "name": "React", "source": "body"})
            if "vue" in body_lower:
                technologies.append({"type": "frontend", "name": "Vue.js", "source": "body"})

        return technologies

    async def _fetch_security_txt(self, client: httpx.AsyncClient, base_url: str) -> Optional[dict]:
        """Tente de récupérer /.well-known/security.txt."""
        for path in ["/.well-known/security.txt", "/security.txt"]:
            try:
                url = urljoin(base_url, path)
                response = await client.get(url, timeout=10.0)
                if response.status_code == 200 and response.text:
                    return {"url": url, "content": response.text[:2000]}
            except Exception:
                continue
        return None

    async def check_availability(self) -> bool:
        return True

    async def close(self) -> None:
        if self._client and not self._client.is_closed:
            await self._client.aclose()