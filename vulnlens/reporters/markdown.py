"""Markdown report generator"""

from pathlib import Path
from typing import Dict
from datetime import datetime

from vulnlens.utils.logger import setup_logger

logger = setup_logger(__name__)


class MarkdownReporter:
    """Generates markdown security reports"""
    
    SEVERITY_EMOJI = {
        "critical": "🚨",
        "high": "⚠️",
        "medium": "⚡",
        "low": "ℹ️",
    }
    
    SEVERITY_COLOR = {
        "critical": "🔴",
        "high": "🟠",
        "medium": "🟡",
        "low": "🔵",
    }
    
    def generate(self, results: Dict, output_path: Path):
        """Generate markdown report"""
        
        logger.info(f"Generating markdown report: {output_path}")
        
        report = self._build_report(results)
        
        # Ensure output directory exists
        output_path.parent.mkdir(parents=True, exist_ok=True)
        
        # Write report
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(report)
        
        logger.info(f"Report saved to {output_path}")
    
    def _build_report(self, results: Dict) -> str:
        """Build complete markdown report"""
        
        sections = []
        
        # Header
        sections.append(self._build_header(results))
        
        # Executive Summary
        sections.append(self._build_summary(results))
        
        # Findings
        sections.append(self._build_findings(results))
        
        # Repository Info
        sections.append(self._build_repo_info(results))
        
        # Footer
        sections.append(self._build_footer())
        
        return "\n\n".join(sections)
    
    def _build_header(self, results: Dict) -> str:
        """Build report header"""
        
        timestamp = results.get("timestamp", datetime.utcnow().isoformat())
        target = results.get("target", "Unknown")
        
        return f"""# 🔍 VulnLens Security Report

**Target**: `{target}`  
**Scan Date**: {timestamp}  
**Scan ID**: {results.get('scan_id', 'N/A')}  
**Mode**: {results.get('mode', 'passive').upper()}

---
"""
    
    def _build_summary(self, results: Dict) -> str:
        """Build executive summary"""
        
        summary = results.get("summary", {})
        total = summary.get("total", 0)
        critical = summary.get("critical", 0)
        high = summary.get("high", 0)
        medium = summary.get("medium", 0)
        low = summary.get("low", 0)
        
        duration = results.get("duration_seconds", 0)
        
        # Determine overall risk level
        if critical > 0:
            risk_level = "🚨 CRITICAL RISK"
            risk_color = "red"
        elif high > 0:
            risk_level = "⚠️ HIGH RISK"
            risk_color = "orange"
        elif medium > 0:
            risk_level = "⚡ MEDIUM RISK"
            risk_color = "yellow"
        elif low > 0:
            risk_level = "ℹ️ LOW RISK"
            risk_color = "blue"
        else:
            risk_level = "✅ NO ISSUES FOUND"
            risk_color = "green"
        
        return f"""## 📊 Executive Summary

**Overall Risk Level**: {risk_level}

**Vulnerabilities Found**: {total}

| Severity | Count |
|----------|-------|
| 🔴 Critical | {critical} |
| 🟠 High | {high} |
| 🟡 Medium | {medium} |
| 🔵 Low | {low} |

**Scan Duration**: {duration:.2f} seconds

---
"""
    
    def _build_findings(self, results: Dict) -> str:
        """Build detailed findings section"""
        
        findings = results.get("findings", [])
        
        if not findings:
            return """## ✅ Findings

No security vulnerabilities detected.

---
"""
        
        # Sort by severity
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        sorted_findings = sorted(
            findings,
            key=lambda x: severity_order.get(x.get("severity", "low"), 99)
        )
        
        sections = ["## 🔍 Detailed Findings\n"]
        
        for idx, finding in enumerate(sorted_findings, 1):
            sections.append(self._format_finding(idx, finding))
        
        return "\n".join(sections) + "\n---\n"
    
    def _format_finding(self, number: int, finding: Dict) -> str:
        """Format a single finding"""
        
        severity = finding.get("severity", "low").lower()
        emoji = self.SEVERITY_EMOJI.get(severity, "ℹ️")
        
        title = finding.get("title", "Unknown Vulnerability")
        category = finding.get("category", "unknown")
        cwe = finding.get("cwe", "N/A")
        file_path = finding.get("file", "Unknown")
        line = finding.get("line_number", "unknown")
        
        description = finding.get("description", "No description provided")
        exploitation = finding.get("exploitation", "Not specified")
        impact = finding.get("impact", "Not specified")
        fix = finding.get("fix", "No fix provided")
        
        vulnerable_code = finding.get("vulnerable_code", "")
        confidence = finding.get("confidence", 0.0)
        
        # Build finding section
        section = f"""### {number}. {emoji} {title}

**Severity**: `{severity.upper()}` | **Category**: `{category}` | **CWE**: {cwe}

**Location**: `{file_path}:{line}`

**Description**:
{description}

"""
        
        if vulnerable_code:
            # Detect language from file extension
            lang = self._detect_language(file_path)
            section += f"""**Vulnerable Code**:
```{lang}
{vulnerable_code}
```"""
        
        section += f"""**Exploitation Scenario**:
{exploitation}

**Potential Impact**:
{impact}

**Recommended Fix**:
**AI Confidence**: {confidence:.0%}

---
"""
        
        return section
    
    def _detect_language(self, file_path: str) -> str:
        """Detect programming language from file extension"""
        
        ext_map = {
            ".py": "python",
            ".js": "javascript",
            ".jsx": "javascript",
            ".ts": "typescript",
            ".tsx": "typescript",
            ".go": "go",
            ".java": "java",
            ".rb": "ruby",
            ".php": "php",
            ".cs": "csharp",
            ".html": "html",
            ".css": "css",
            ".sql": "sql",
        }
        
        ext = Path(file_path).suffix.lower()
        return ext_map.get(ext, "")
    
    def _build_repo_info(self, results: Dict) -> str:
        """Build repository information section"""
        
        metadata = results.get("repo_metadata", {})
        
        files_analyzed = metadata.get("files_analyzed", 0)
        languages = metadata.get("languages", [])
        frameworks = metadata.get("frameworks", [])
        
        return f"""## 📦 Repository Information

**Files Analyzed**: {files_analyzed}

**Languages Detected**: {', '.join(languages) if languages else 'None'}

**Frameworks Detected**: {', '.join(frameworks) if frameworks else 'None'}

---
"""
    
    def _build_footer(self) -> str:
        """Build report footer"""
        
        return """## 📚 Additional Resources

- [OWASP Top 10](https://owasp.org/www-project-top-ten/)
- [CWE Database](https://cwe.mitre.org/)
- [VulnLens Documentation](https://github.com/YOUR_USERNAME/vulnlens)

---

**Generated by VulnLens** - AI-Powered Security Auditor  
*This report was generated by AI and should be reviewed by security professionals.*
"""