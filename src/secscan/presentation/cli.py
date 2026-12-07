"""Interface CLI - Point d'entrée principal (Phase 5)."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn, TimeElapsedColumn

from secscan.domain.target import Target
from secscan.application.orchestrator import ScanConfig, ScanOrchestrator, scan_target
from secscan.application.rules_engine import RulesEngineConfig
from secscan.domain.severity import Severity

app = typer.Typer(
    name="secscan",
    help="Outil d'audit de sécurité passif pour applications web",
    add_completion=False,
    rich_markup_mode="rich",
)

console = Console()


def version_callback(value: bool) -> None:
    if value:
        from secscan import __version__
        console.print(f"secscan version [bold]{__version__}[/bold]")
        raise typer.Exit()


@app.callback()
def main(
    version: bool = typer.Option(False, "--version", "-v", callback=version_callback, is_eager=True, help="Afficher la version"),
) -> None:
    """secscan - Audit de sécurité passif pour applications web."""
    pass


@app.command("analyse")
def analyse(
    target: str = typer.Argument(..., help="URL cible (ex: https://example.com)"),
    output_dir: Optional[Path] = typer.Option(None, "--output", "-o", help="Dossier de sortie pour les rapports"),
    formats: str = typer.Option("json,md,html,sarif", "--format", "-f", help="Formats de rapport (json,md,html,sarif)"),
    no_dns_validation: bool = typer.Option(False, "--no-dns-validation", help="Désactiver validation DNS (anti rebinding)"),
    scanners: str = typer.Option("dns,tls,rdap,http", "--scanners", "-s", help="Scanners à exécuter (dns,tls,rdap,http)"),
    rate_limit: float = typer.Option(10.0, "--rate-limit", help="Requêtes par seconde par hôte"),
    rate_burst: int = typer.Option(5, "--rate-burst", help="Burst maximal (token bucket)"),
    timeout: int = typer.Option(30, "--timeout", "-t", help="Timeout en secondes par requête"),
    user_agent: str = typer.Option("secscan/0.1.0 (+https://github.com/example/secscan)", "--user-agent", help="User-Agent HTTP"),
    min_severity: str = typer.Option("info", "--min-severity", help="Sévérité minimale (info,low,medium,high,critical)"),
    disabled_rules: str = typer.Option("", "--disable-rules", help="IDs de règles à désactiver (séparés par virgules)"),
    include_raw: bool = typer.Option(False, "--include-raw", help="Inclure valeurs brutes dans JSON (ATTENTION: données sensibles)"),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Mode silencieux (sortie JSON seulement)"),
) -> None:
    """Lance un audit de sécurité sur la cible spécifiée."""
    # Parse formats
    format_list = tuple(f.strip() for f in formats.split(",") if f.strip())
    valid_formats = {"json", "md", "html", "sarif"}
    invalid = set(format_list) - valid_formats
    if invalid:
        console.print(f"[red]Formats invalides: {', '.join(invalid)}. Valides: {', '.join(valid_formats)}[/red]")
        raise typer.Exit(1)

    # Parse scanners
    scanner_list = tuple(s.strip() for s in scanners.split(",") if s.strip())
    valid_scanners = {"dns", "tls", "rdap", "http"}
    invalid_s = set(scanner_list) - valid_scanners
    if invalid_s:
        console.print(f"[red]Scanners invalides: {', '.join(invalid_s)}. Valides: {', '.join(valid_scanners)}[/red]")
        raise typer.Exit(1)

    # Parse min_severity
    try:
        min_sev = Severity(min_severity.lower())
    except ValueError:
        console.print(f"[red]Sévérité invalide: {min_severity}. Valides: {', '.join(s.value for s in Severity)}[/red]")
        raise typer.Exit(1)

    # Parse disabled rules
    disabled = set(r.strip() for r in disabled_rules.split(",") if r.strip())

    # Config
    config = ScanConfig(
        target_url=target,
        validate_dns=not no_dns_validation,
        scanners=scanner_list,
        rate_limit=rate_limit,
        rate_burst=rate_burst,
        timeout_seconds=timeout,
        user_agent=user_agent,
        rules_config=RulesEngineConfig(
            min_severity=min_sev,
            disabled_rule_ids=disabled,
        ),
        output_dir=output_dir,
        output_formats=format_list,
        include_raw_evidence=include_raw,
    )

    # Exécuter le scan
    if quiet:
        # Mode silencieux - sortie JSON seulement
        result = asyncio.run(_run_scan_quiet(config))
        sys.exit(0 if result.success else 1)
    else:
        # Mode interactif avec Rich
        asyncio.run(_run_scan_interactive(config))


async def _run_scan_quiet(config: ScanConfig):
    """Mode silencieux pour CI/CD."""
    result = await scan_target(config)

    if not result.success:
        print(json.dumps({"success": False, "error": result.error}), file=sys.stderr)
        return result

    # Sortie JSON du résumé
    summary = result.scan_report.summary.to_dict()
    summary["success"] = True
    summary["scan_id"] = result.scan_report.scan_id
    summary["target"] = result.target.url
    summary["saved_files"] = {k: str(v) for k, v in result.saved_files.items()}
    print(json.dumps(summary, ensure_ascii=False))

    return result


async def _run_scan_interactive(config: ScanConfig):
    """Mode interactif avec affichage Rich."""
    console.print(Panel.fit(
        f"[bold]secscan[/bold] - Audit de sécurité passif\n"
        f"Cible: [cyan]{config.target_url}[/cyan]\n"
        f"Scanners: [yellow]{', '.join(config.scanners)}[/yellow]",
        title="Démarrage du scan",
        border_style="blue",
    ))

    orchestrator = ScanOrchestrator(config)

    try:
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            TimeElapsedColumn(),
            console=console,
        ) as progress:
            task = progress.add_task("Validation de la cible...", total=None)

            # Validation cible
            target = Target.from_url(config.target_url, validate_dns=config.validate_dns)
            progress.update(task, description=f"Cible validée: {target.host}:{target.port}")

            # Exécution scanners
            progress.update(task, description="Exécution des scanners...")
            result = await orchestrator.run()

        if not result.success:
            console.print(Panel(
                f"[red]Échec du scan:[/red] {result.error}",
                title="Erreur",
                border_style="red",
            ))
            sys.exit(1)

        # Afficher le résumé
        _display_summary(result)

        # Afficher les fichiers générés
        if result.saved_files:
            console.print("\n[bold]Rapports générés:[/bold]")
            for fmt, path in result.saved_files.items():
                console.print(f"  [green]✓[/green] {fmt.upper()}: {path}")

        # Code de sortie selon sévérité max
        max_sev = result.scan_report.summary.max_severity
        if max_sev in (Severity.CRITICAL, Severity.HIGH):
            sys.exit(2)  # Findings critiques/élevés trouvés
        elif max_sev == Severity.MEDIUM:
            sys.exit(1)  # Findings moyens trouvés
        else:
            sys.exit(0)  # Rien d'important

    finally:
        await orchestrator.close()


def _display_summary(result: ScanResult) -> None:
    """Affiche un résumé formaté des résultats."""
    summary = result.scan_report.summary

    # Tableau sévérité
    table = Table(title="Résumé des constats", show_header=True, header_style="bold")
    table.add_column("Sévérité", style="bold")
    table.add_column("Nombre", justify="right")
    table.add_column("Score", justify="right")

    severity_data = [
        ("🔴 Critique", "critical", summary.critical_count, 20),
        ("🟠 Élevé", "high", summary.high_count, 10),
        ("🟡 Moyen", "medium", summary.medium_count, 5),
        ("🟢 Faible", "low", summary.low_count, 1),
        ("🔵 Info", "info", summary.info_count, 0),
    ]

    for label, key, count, weight in severity_data:
        if count > 0:
            table.add_row(label, str(count), str(count * weight))

    table.add_row("[bold]Total[/bold]", f"[bold]{summary.total}[/bold]", f"[bold]{summary.risk_score}[/bold]")
    console.print(table)

    # Par source
    if summary.by_source:
        source_table = Table(title="Par source", show_header=True)
        source_table.add_column("Source")
        source_table.add_column("Constats", justify="right")
        for source, count in sorted(summary.by_source.items()):
            source_table.add_row(source.upper(), str(count))
        console.print(source_table)

    # Top findings
    if result.scan_report.findings:
        console.print("\n[bold]Constats principaux:[/bold]")
        findings_table = Table(show_header=True)
        findings_table.add_column("ID Règle")
        findings_table.add_column("Sévérité")
        findings_table.add_column("Description")
        findings_table.add_column("Source")

        for finding in result.scan_report.findings[:10]:  # Top 10
            sev_color = {
                "critical": "red",
                "high": "orange3",
                "medium": "yellow",
                "low": "green",
                "info": "blue",
            }.get(finding.severity.value, "white")

            findings_table.add_row(
                finding.rule_id,
                f"[{sev_color}]{finding.severity.label}[/{sev_color}]",
                finding.description[:60] + ("..." if len(finding.description) > 60 else ""),
                finding.source.upper(),
            )
        console.print(findings_table)

    # Métadonnées scan
    console.print(f"\n[dim]Scan ID: {result.scan_report.scan_id}[/dim]")
    console.print(f"[dim]Durée: {result.scan_report.duration_ms}ms[/dim]")
    console.print(f"[dim]Cible: {result.target.url} ({', '.join(result.target.resolved_ips)})[/dim]")


@app.command("rules")
def list_rules(
    source: Optional[str] = typer.Option(None, "--source", help="Filtrer par source (dns,tls,http,rdap)"),
    severity: Optional[str] = typer.Option(None, "--severity", help="Filtrer par sévérité minimale"),
) -> None:
    """Liste les règles de détection disponibles."""
    from secscan.domain.severity import DEFAULT_RULES, get_rules_by_source, get_rules_by_severity, Severity

    rules = DEFAULT_RULES

    if source:
        rules = get_rules_by_source(source)

    if severity:
        try:
            min_sev = Severity(severity.lower())
            rules = get_rules_by_severity(min_sev)
        except ValueError:
            console.print(f"[red]Sévérité invalide: {severity}[/red]")
            raise typer.Exit(1)

    table = Table(title=f"Règles de détection ({len(rules)})", show_header=True)
    table.add_column("ID", no_wrap=True)
    table.add_column("Nom")
    table.add_column("Sévérité")
    table.add_column("Source")
    table.add_column("Collecteurs")
    table.add_column("Description")

    for rule in rules:
        sev_color = {
            "critical": "red",
            "high": "orange3",
            "medium": "yellow",
            "low": "green",
            "info": "blue",
        }.get(rule.severity.value, "white")

        table.add_row(
            rule.id,
            rule.name,
            f"[{sev_color}]{rule.severity.label}[/{sev_color}]",
            rule.source.upper(),
            ", ".join(rule.collectors),
            rule.description[:50] + ("..." if len(rule.description) > 50 else ""),
        )

    console.print(table)


@app.command("validate")
def validate_target(
    target_url: str = typer.Argument(..., help="URL à valider"),
    dns: bool = typer.Option(True, "--dns/--no-dns", help="Valider la résolution DNS"),
) -> None:
    """Valide une cible (anti-SSRF, DNS rebinding)."""
    try:
        target = Target.from_url(target_url, validate_dns=dns)

        console.print(Panel(
            f"[green]✓ Cible valide[/green]\n\n"
            f"URL: [cyan]{target.url}[/cyan]\n"
            f"Host: [cyan]{target.host}[/cyan]\n"
            f"Port: [cyan]{target.port}[/cyan]\n"
            f"Schéma: [cyan]{target.scheme}[/cyan]\n"
            f"Est IP: [cyan]{target.is_ip}[/cyan]\n"
            f"IPs résolues: [cyan]{', '.join(target.resolved_ips) or 'N/A'}[/cyan]\n"
            f"Validé le: [cyan]{target.validated_at.isoformat()}[/cyan]",
            title="Validation réussie",
            border_style="green",
        ))

    except Exception as e:
        console.print(Panel(
            f"[red]✗ Cible invalide[/red]\n\n"
            f"Erreur: {type(e).__name__}: {e}",
            title="Validation échouée",
            border_style="red",
        ))
        sys.exit(1)


@app.command("scanners")
def list_scanners() -> None:
    """Liste les scanners disponibles."""
    from secscan.infrastructure.scanners.dns_scanner import DNSScanner
    from secscan.infrastructure.scanners.tls_scanner import TLSScanner
    from secscan.infrastructure.scanners.rdap_scanner import RDAPScanner
    from secscan.infrastructure.scanners.http_scanner import HTTPScanner
    from secscan.infrastructure.scanners.base import BaseScannerConfig

    config = BaseScannerConfig()

    scanners = [
        ("dns", DNSScanner(config)),
        ("tls", TLSScanner(config)),
        ("rdap", RDAPScanner(config)),
        ("http", HTTPScanner(config)),
    ]

    table = Table(title="Scanners disponibles", show_header=True)
    table.add_column("Nom")
    table.add_column("Version")
    table.add_column("Description")

    for name, scanner in scanners:
        table.add_row(
            name,
            scanner.version,
            {
                "dns": "Enregistrements DNS (A, AAAA, MX, NS, TXT, CAA, SPF, DMARC, DNSSEC)",
                "tls": "Certificat TLS, chaîne, versions, SAN, hostname match",
                "rdap": "Informations d'enregistrement domaine (RDAP)",
                "http": "Headers sécurité, cookies, redirections, technologies",
            }[name],
        )

    console.print(table)


# Compatibilité: `python analyse.py <URL>`
def analyse_entry() -> None:
    """Point d'entrée pour `python analyse.py` (compatibilité)."""
    app()


if __name__ == "__main__":
    app()