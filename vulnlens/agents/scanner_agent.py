"""Scanner agent for validating AI-detected vulnerabilities"""

from typing import Dict, List, Optional

from vulnlens.scanners.auth_scanner import AuthScanner
from vulnlens.scanners.injection_scanner import InjectionScanner
from vulnlens.scanners.xss_scanner import XSSScanner
from vulnlens.utils.config import VulnLensConfig
from vulnlens.utils.logger import setup_logger

logger = setup_logger(__name__)


class ScannerAgent:
    """Validates vulnerabilities using specialized scanners"""
    
    def __init__(self, config: VulnLensConfig):
        self.config = config
        self.logger = setup_logger(__name__)
        
        # Initialize scanners
        self.scanners = {
            "auth": AuthScanner(config),
            "injection": InjectionScanner(config),
            "xss": XSSScanner(config),
        }
    
    def validate(self, vulnerabilities: List[Dict], repo_data: Dict) -> List[Dict]:
        """
        Validate AI-detected vulnerabilities
        
        Args:
            vulnerabilities: List of vulnerabilities from AI
            repo_data: Repository data
            
        Returns:
            List of validated vulnerabilities
        """
        self.logger.info(f"Validating {len(vulnerabilities)} vulnerabilities...")
        
        validated = []
        
        for vuln in vulnerabilities:
            category = vuln.get("category", "unknown")
            
            # Route to appropriate scanner
            scanner = self.scanners.get(category)
            
            if scanner:
                is_valid = scanner.validate(vuln, repo_data)
                if is_valid:
                    validated.append(vuln)
                else:
                    self.logger.debug(f"Vulnerability rejected: {vuln.get('title')}")
            else:
                # No specific scanner - accept if confidence is high
                if vuln.get("confidence", 0) >= 0.7:
                    validated.append(vuln)
        
        self.logger.info(f"Validated {len(validated)} vulnerabilities")
        
        return validated
    
    def active_scan(self, url: str, vulnerabilities: List[Dict]) -> List[Dict]:
        """
        Perform active scanning on live website
        
        Args:
            url: Website URL
            vulnerabilities: Known vulnerabilities to test
            
        Returns:
            Additional findings from active testing
        """
        self.logger.info(f"Starting active scan of {url}...")
        
        if not self.config.safe_mode:
            self.logger.warning("Active scanning in non-safe mode!")
        
        findings = []
        
        # This would contain actual HTTP testing
        # For MVP, we'll skip to keep it safe
        self.logger.info("Active scanning: Feature in development")
        
        return findings