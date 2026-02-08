"""Test script to run vulnlens doctor command"""

import os
import sys
from pathlib import Path
from rich.console import Console
from rich.table import Table

console = Console()

def doctor():
    """🩺 Check VulnLens installation and configuration"""
    
    console.print("[bold]Running diagnostics...[/bold]\n")
    
    checks = []
    
    # Check Python version
    py_version = f"{sys.version_info.major}.{sys.version_info.minor}"
    checks.append(("Python 3.11+", float(py_version) >= 3.11, py_version))
    
    # Check API keys
    anthropic_key = os.getenv("ANTHROPIC_API_KEY")
    checks.append(("Anthropic API Key", bool(anthropic_key), "Set" if anthropic_key else "Not set"))
    
    # Check dependencies
    try:
        import anthropic
        checks.append(("anthropic library", True, "Installed"))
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

if __name__ == "__main__":
    doctor()
