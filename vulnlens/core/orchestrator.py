"""Main orchestration engine for VulnLens security scanning"""

from pathlib import Path
from typing import Dict, List, Optional

from vulnlens.core.repo_analyzer import RepoAnalyzer
from vulnlens.core.context_builder import ContextBuilder
from vulnlens.utils.config import VulnLensConfig
from vulnlens.utils.logger import setup_logger


class VulnLensOrchestrator:
    """
    Main orchestrator that coordinates the security scanning process.
    
    This class manages the workflow of:
    1. Analyzing the target repository/directory
    2. Building security context
    3. Running security scans
    4. Generating reports
    """
    
    def __init__(self, config: VulnLensConfig, verbose: bool = False):
        """
        Initialize the orchestrator
        
        Args:
            config: VulnLens configuration
            verbose: Enable verbose logging
        """
        self.config = config
        self.verbose = verbose
        self.logger = setup_logger(__name__)
        
        # Initialize components
        self.repo_analyzer = RepoAnalyzer(config)
        self.context_builder = ContextBuilder(config)
        
        self.logger.info("VulnLens orchestrator initialized")
    
    def scan(self, target: str, website_url: Optional[str] = None) -> Dict:
        """
        Run a security scan on the target
        
        Args:
            target: GitHub URL or local directory path
            website_url: Optional live website URL to test
            
        Returns:
            Dictionary containing scan results
        """
        self.logger.info(f"Starting scan of target: {target}")
        
        # Step 1: Analyze repository
        self.logger.info("Step 1: Analyzing repository...")
        repo_data = self.repo_analyzer.analyze(target)
        
        # Step 2: Build security context
        self.logger.info("Step 2: Building security context...")
        context = self.context_builder.build_context(repo_data)
        
        # Step 3: Run security analysis
        self.logger.info("Step 3: Running security analysis...")
        findings = self._run_security_analysis(repo_data, context, website_url)
        
        # Compile results
        results = {
            "target": target,
            "website_url": website_url,
            "repo_data": repo_data,
            "context": context,
            "findings": findings,
            "scan_mode": self.config.scan_mode,
        }
        
        self.logger.info(f"Scan complete. Found {len(findings)} potential issues.")
        return results
    
    def _run_security_analysis(
        self, 
        repo_data: Dict, 
        context: Dict,
        website_url: Optional[str] = None
    ) -> List[Dict]:
        """
        Run security analysis on the codebase
        
        Args:
            repo_data: Repository analysis data
            context: Security context
            website_url: Optional live website URL
            
        Returns:
            List of security findings
        """
        findings = []
        
        # TODO: Implement AI-powered security analysis
        # This is a placeholder that will be implemented with:
        # - Static code analysis
        # - Pattern matching for common vulnerabilities
        # - AI-powered deep analysis
        # - Dynamic testing (if website_url provided)
        
        self.logger.warning("Security analysis not yet fully implemented")
        
        # Placeholder findings for testing
        if self.verbose:
            findings.append({
                "severity": "info",
                "title": "Scan Placeholder",
                "description": "Security analysis engine is under development",
                "file": "N/A",
                "line": 0,
                "recommendation": "Full implementation coming soon",
            })
        
        return findings
    
    def report(self, results: Dict, output_path: str) -> None:
        """
        Generate a security report
        
        Args:
            results: Scan results
            output_path: Path to save the report
        """
        self.logger.info(f"Generating report: {output_path}")
        
        # TODO: Implement comprehensive report generation
        # This is a placeholder that will be implemented with:
        # - Markdown report generation
        # - HTML report generation
        # - JSON export
        # - PDF export (optional)
        
        output_file = Path(output_path)
        
        # Generate basic markdown report
        report_content = self._generate_markdown_report(results)
        
        # Write report
        output_file.parent.mkdir(parents=True, exist_ok=True)
        with open(output_file, "w", encoding="utf-8") as f:
            f.write(report_content)
        
        self.logger.info(f"Report saved to: {output_path}")
    
    def _generate_markdown_report(self, results: Dict) -> str:
        """
        Generate a markdown security report
        
        Args:
            results: Scan results
            
        Returns:
            Markdown formatted report
        """
        findings = results.get("findings", [])
        repo_data = results.get("repo_data", {})
        
        # Build report
        lines = [
            "# VulnLens Security Report",
            "",
            f"**Target:** {results.get('target', 'N/A')}",
            f"**Scan Mode:** {results.get('scan_mode', 'passive')}",
            f"**Total Files Analyzed:** {repo_data.get('total_files', 0)}",
            f"**Languages:** {', '.join(repo_data.get('languages', []))}",
            f"**Frameworks:** {', '.join(repo_data.get('frameworks', []))}",
            "",
            "---",
            "",
            "## Summary",
            "",
            f"**Total Findings:** {len(findings)}",
            "",
        ]
        
        # Count by severity
        severity_counts = {
            "critical": sum(1 for f in findings if f.get("severity") == "critical"),
            "high": sum(1 for f in findings if f.get("severity") == "high"),
            "medium": sum(1 for f in findings if f.get("severity") == "medium"),
            "low": sum(1 for f in findings if f.get("severity") == "low"),
        }
        
        lines.extend([
            f"- 🔴 **Critical:** {severity_counts['critical']}",
            f"- 🟠 **High:** {severity_counts['high']}",
            f"- 🟡 **Medium:** {severity_counts['medium']}",
            f"- 🔵 **Low:** {severity_counts['low']}",
            "",
            "---",
            "",
        ])
        
        # List findings
        if findings:
            lines.append("## Findings")
            lines.append("")
            
            for i, finding in enumerate(findings, 1):
                severity = finding.get("severity", "unknown").upper()
                title = finding.get("title", "Unknown Issue")
                description = finding.get("description", "No description")
                file_path = finding.get("file", "N/A")
                line_num = finding.get("line", 0)
                recommendation = finding.get("recommendation", "No recommendation")
                
                lines.extend([
                    f"### {i}. [{severity}] {title}",
                    "",
                    f"**File:** `{file_path}:{line_num}`",
                    "",
                    f"**Description:** {description}",
                    "",
                    f"**Recommendation:** {recommendation}",
                    "",
                    "---",
                    "",
                ])
        else:
            lines.extend([
                "## No Issues Found",
                "",
                "✅ No security vulnerabilities were detected in this scan.",
                "",
            ])
        
        # Footer
        lines.extend([
            "---",
            "",
            "*Generated by VulnLens - AI-Powered Security Auditor*",
            "",
        ])
        
        return "\n".join(lines)
