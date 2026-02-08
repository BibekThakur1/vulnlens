"""Main CLI entry point for VulnLens"""

import os
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.table import Table

from vulnlens.core.orchestrator import VulnLensOrchestrator
from vulnlens.utils.config import load_config
from vulnlens.utils.logger import setup_logger

app = typer.Typer(
    name="vulnlens",
    help="🔍 AI-powered security auditor for web applications",
    add_completion=False,
)
console = Console()
logger = setup_logger(__name__)


def print_banner():
    """Display VulnLens banner"""
    banner = """
    ╦  ╦╦ ╦╦  ╔╗╔╦  ╔═╗╔╗╔╔═╗
    ╚╗╔╝║ ║║  ║║║║  ║╣ ║║║╚═╗
     ╚╝ ╚═╝╩═╝╝╚╝╩═╝╚═╝╝╚╝╚═╝
    AI-Powered Security Auditor v0.1.0
    """
    console.print(Panel(banner, style="bold blue", border_style="blue"))


@app.command()
def scan(
    target: str = typer.Argument(..., help="GitHub URL or local directory path"),
    url: Optional[str] = typer.Option(None, help="Live website URL to test"),
    mode: str = typer.Option("passive", help="Scan mode: passive | active | exploit"),
    output: str = typer.Option("report.md", help="Output report filename"),
    output_dir: Path = typer.Option(Path("./reports"), help="Output directory"),
    ai_provider: str = typer.Option("anthropic", help="AI provider: anthropic | openai"),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Enable verbose logging"),
):
    """
    🔍 Scan a GitHub repository or local directory for security vulnerabilities
    
    Examples:
    
        vulnlens scan https://github.com/user/repo
        
        vulnlens scan ./my-project --url https://myapp.com
        
        vulnlens scan ./code --mode active --output my-scan.md
    """
    print_banner()
    
    # Load configuration
    config = load_config()
    
    # Override with CLI arguments
    if ai_provider:
        config.ai_provider = ai_provider
    if mode:
        config.scan_mode = mode
    if verbose:
        config.verbose = True
    
    # Validate mode
    if mode not in ["passive", "active", "exploit"]:
        console.print("[red]❌ Invalid mode. Use: passive | active | exploit[/red]")
        raise typer.Exit(1)
    
    # Safety check for exploit mode
    if mode == "exploit":
        consent = typer.confirm(
            "⚠️  Exploit mode will attempt safe proof-of-concept attacks. Continue?"
        )
        if not consent:
            console.print("[yellow]Scan cancelled.[/yellow]")
            raise typer.Exit(0)
    
    # Create output directory
    output_dir.mkdir(parents=True, exist_ok=True)
    output_path = output_dir / output
    
    console.print(f"\n[bold]Target:[/bold] {target}")
    console.print(f"[bold]Mode:[/bold] {mode}")
    console.print(f"[bold]Output:[/bold] {output_path}\n")
    
    try:
        # Initialize orchestrator
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console,
        ) as progress:
            task = progress.add_task("🔧 Initializing VulnLens...", total=None)
            
            orchestrator = VulnLensOrchestrator(
                config=config,
                verbose=verbose,
            )
            
            progress.update(task, description="🔍 Analyzing target...")
            
            # Run scan
            results = orchestrator.scan(target=target, website_url=url)
            
            progress.update(task, description="📝 Generating report...")
            
            # Generate report
            orchestrator.report(results=results, output_path=str(output_path))
            
            progress.update(task, description="✅ Scan complete!", completed=True)
        
        # Display summary
        display_summary(results)
        
        console.print(f"\n[green]✅ Report saved to: {output_path}[/green]")
        
    except Exception as e:
        logger.error(f"Scan failed: {e}", exc_info=True)
        console.print(f"\n[red]❌ Scan failed: {e}[/red]")
        raise typer.Exit(1)


@app.command()
def config(
    show: bool = typer.Option(False, "--show", help="Show current configuration"),
    init: bool = typer.Option(False, "--init", help="Initialize configuration file"),
):
    """⚙️  Manage VulnLens configuration"""
    
    if init:
        env_file = Path.cwd() / ".env"
        
        if env_file.exists():
            overwrite = typer.confirm(f".env already exists. Overwrite?")
            if not overwrite:
                raise typer.Exit(0)
        
        # Create .env file
        env_content = """# VulnLens Configuration

# API Keys (REQUIRED)
ANTHROPIC_API_KEY=your_anthropic_api_key_here

# AI Configuration
AI_PROVIDER=anthropic
AI_MODEL=claude-sonnet-4-20250514
AI_MAX_TOKENS=4000
AI_TEMPERATURE=0.1

# Scan Configuration
SCAN_MODE=passive
SCAN_TIMEOUT=300
MAX_FILE_SIZE=1048576
MAX_REPO_SIZE=104857600

# Output Configuration
OUTPUT_FORMAT=markdown
OUTPUT_DIR=./reports
VERBOSE=false

# Safety Configuration
SAFE_MODE=true
REQUIRE_CONSENT=true
RATE_LIMIT_ENABLED=true
MAX_SCANS_PER_HOUR=10
"""
        
        with open(env_file, "w") as f:
            f.write(env_content)
        
        console.print(f"[green]✅ Created .env file. Please edit with your API keys.[/green]")
    
    if show:
        config = load_config()
        table = Table(title="VulnLens Configuration")
        table.add_column("Setting", style="cyan")
        table.add_column("Value", style="green")
        
        table.add_row("AI Provider", config.ai_provider)
        table.add_row("AI Model", config.ai_model)
        table.add_row("Scan Mode", config.scan_mode)
        table.add_row("Safe Mode", str(config.safe_mode))
        table.add_row("Output Format", config.output_format)
        
        console.print(table)

@app.command()
def doctor():
    """🩺 Check VulnLens installation and configuration"""
    
    console.print("[bold]Running diagnostics...[/bold]\n")
    
    checks = []
    
    # Check Python version
    import sys
    py_version = f"{sys.version_info.major}.{sys.version_info.minor}"
    checks.append(("Python 3.11+", float(py_version) >= 3.11, py_version))
    
    # Check API keys
    anthropic_key = os.getenv("ANTHROPIC_API_KEY")
    api_key_valid = bool(anthropic_key and anthropic_key.startswith("sk-ant-"))
    checks.append((
        "Anthropic API Key", 
        api_key_valid, 
        f"Valid format" if api_key_valid else "Invalid or missing"
    ))
    
    # Test API connection
    api_works = False
    if api_key_valid:
        try:
            from anthropic import Anthropic
            client = Anthropic(api_key=anthropic_key)
            response = client.messages.create(
                model="claude-sonnet-4-20250514",
                max_tokens=10,
                messages=[{"role": "user", "content": "test"}]
            )
            api_works = True
            checks.append(("API Connection", True, "Working"))
        except Exception as e:
            checks.append(("API Connection", False, f"Failed: {str(e)[:50]}"))
    else:
        checks.append(("API Connection", False, "Skipped (no key)"))
    
    # Check dependencies
    try:
        import anthropic
        checks.append(("anthropic library", True, f"v{anthropic.__version__}"))
    except ImportError:
        checks.append(("anthropic library", False, "Not installed"))
    
    try:
        import git
        checks.append(("gitpython library", True, "Installed"))
    except ImportError:
        checks.append(("gitpython library", False, "Not installed"))
    
    try:
        import httpx
        checks.append(("httpx library", True, "Installed"))
    except ImportError:
        checks.append(("httpx library", False, "Not installed"))
    
    # Display results
    table = Table(title="System Check")
    table.add_column("Component", style="cyan")
    table.add_column("Status", style="bold")
    table.add_column("Details", style="dim")
    
    for name, status, details in checks:
        status_icon = "✅" if status else "❌"
        status_style = "green" if status else "red"
        table.add_row(name, f"[{status_style}]{status_icon}[/{status_style}]", str(details))
    
    console.print(table)
    
    # Overall status
    all_passed = all(check[1] for check in checks)
    if all_passed:
        console.print("\n[green]✅ All checks passed! VulnLens is ready.[/green]")
    else:
        console.print("\n[red]❌ Some checks failed. Please resolve issues above.[/red]")
        
        if not api_key_valid:
            console.print("\n[yellow]💡 To fix API key issue:[/yellow]")
            console.print("1. Get key from: https://console.anthropic.com/settings/keys")
            console.print("2. Add to .env: ANTHROPIC_API_KEY=sk-ant-api03-...")
            console.print("3. Run: vulnlens config --init")

def display_summary(results: dict):
    """Display scan results summary"""
    
    findings = results.get("findings", [])
    
    # Count by severity
    severity_counts = {
        "critical": sum(1 for f in findings if f.get("severity") == "critical"),
        "high": sum(1 for f in findings if f.get("severity") == "high"),
        "medium": sum(1 for f in findings if f.get("severity") == "medium"),
        "low": sum(1 for f in findings if f.get("severity") == "low"),
    }
    
    # Create summary table
    table = Table(title="🔍 Scan Summary", show_header=True, header_style="bold magenta")
    table.add_column("Severity", style="bold")
    table.add_column("Count", justify="right")
    
    table.add_row("[red]Critical[/red]", f"[red]{severity_counts['critical']}[/red]")
    table.add_row("[orange1]High[/orange1]", f"[orange1]{severity_counts['high']}[/orange1]")
    table.add_row("[yellow]Medium[/yellow]", f"[yellow]{severity_counts['medium']}[/yellow]")
    table.add_row("[blue]Low[/blue]", f"[blue]{severity_counts['low']}[/blue]")
    
    console.print("\n")
    console.print(table)
    console.print(f"\n[bold]Total Findings:[/bold] {len(findings)}")


@app.command()
def version():
    """📦 Show VulnLens version"""
    from vulnlens import __version__
    console.print(f"VulnLens v{__version__}")


if __name__ == "__main__":
    app()