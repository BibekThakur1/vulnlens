"""Cross-Site Scripting (XSS) vulnerability scanner"""

import re
from typing import Dict

from vulnlens.utils.config import VulnLensConfig
from vulnlens.utils.logger import setup_logger


class XSSScanner:
    """Scans for XSS vulnerabilities"""
    
    XSS_PATTERNS = [
        r'innerHTML\s*=',  # Direct innerHTML assignment
        r'document\.write\(',  # document.write usage
        r'eval\(',  # eval usage
        r'dangerouslySetInnerHTML',  # React dangerous prop
        r'\$\{.*\}.*html',  # Template literal in HTML
    ]
    
    def __init__(self, config: VulnLensConfig):
        self.config = config
        self.logger = setup_logger(__name__)
    
    def validate(self, vuln: Dict, repo_data: Dict) -> bool:
        """Validate XSS vulnerability"""
        
        file_path = vuln.get("file", "")
        file_content = self._get_file_content(file_path, repo_data)
        
        if not file_content:
            return False
        
        # Check for XSS patterns
        for pattern in self.XSS_PATTERNS:
            if re.search(pattern, file_content, re.IGNORECASE):
                return True
        
        return False
    
    def _get_file_content(self, file_path: str, repo_data: Dict) -> str:
        """Get file content from repo data"""
        for file in repo_data.get("files", []):
            if file["path"] == file_path:
                return file["content"]
        return ""