"""SQL/NoSQL injection vulnerability scanner"""

import re
from typing import Dict

from vulnlens.utils.config import VulnLensConfig
from vulnlens.utils.logger import setup_logger


class InjectionScanner:
    """Scans for injection vulnerabilities"""
    
    # Known dangerous patterns
    INJECTION_PATTERNS = [
        r'query\s*=\s*["\'].*\$\{',  # String interpolation in queries
        r'query\s*=\s*.*\+.*',  # String concatenation in queries
        r'db\.query\([^?]',  # Query without parameterization
        r'execute\(["\'].*%s',  # Python string formatting in SQL
        r'mysql_query\(\$',  # PHP direct query
        r'db\.collection\(.*\)\.find\(\{.*\$',  # NoSQL injection
    ]
    
    def __init__(self, config: VulnLensConfig):
        self.config = config
        self.logger = setup_logger(__name__)
    
    def validate(self, vuln: Dict, repo_data: Dict) -> bool:
        """Validate injection vulnerability"""
        
        file_path = vuln.get("file", "")
        file_content = self._get_file_content(file_path, repo_data)
        
        if not file_content:
            return False
        
        # Check for injection patterns
        for pattern in self.INJECTION_PATTERNS:
            if re.search(pattern, file_content, re.IGNORECASE):
                return True
        
        # Check if vulnerable code snippet exists
        vulnerable_code = vuln.get("vulnerable_code", "")
        if vulnerable_code:
            # Remove whitespace for comparison
            clean_vuln = re.sub(r'\s+', '', vulnerable_code.lower())
            clean_content = re.sub(r'\s+', '', file_content.lower())
            
            if clean_vuln in clean_content:
                return True
        
        return False
    
    def _get_file_content(self, file_path: str, repo_data: Dict) -> str:
        """Get file content from repo data"""
        for file in repo_data.get("files", []):
            if file["path"] == file_path:
                return file["content"]
        return ""