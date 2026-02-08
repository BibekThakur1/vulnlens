"""Authentication and authorization vulnerability scanner"""

import re
from typing import Dict

from vulnlens.utils.config import VulnLensConfig
from vulnlens.utils.logger import setup_logger


class AuthScanner:
    """Scans for authentication and authorization issues"""
    
    def __init__(self, config: VulnLensConfig):
        self.config = config
        self.logger = setup_logger(__name__)
    
    def validate(self, vuln: Dict, repo_data: Dict) -> bool:
        """Validate authentication vulnerability"""
        
        file_path = vuln.get("file", "")
        
        # Find the actual file content
        file_content = self._get_file_content(file_path, repo_data)
        
        if not file_content:
            return False
        
        # Look for authentication patterns
        auth_patterns = [
            r'password\s*=\s*["\']',  # Hardcoded passwords
            r'jwt\.sign\(',  # JWT usage
            r'session\[',  # Session usage
            r'authenticate\(',  # Auth functions
            r'login\(',  # Login functions
            r'req\.user',  # User objects
        ]
        
        # Check if vulnerable code actually exists
        vulnerable_code = vuln.get("vulnerable_code", "")
        if vulnerable_code and vulnerable_code.strip() not in file_content:
            self.logger.debug(f"Vulnerable code not found in {file_path}")
            return False
        
        # Verify auth patterns exist
        pattern_found = any(re.search(pattern, file_content, re.IGNORECASE) 
                          for pattern in auth_patterns)
        
        return pattern_found
    
    def _get_file_content(self, file_path: str, repo_data: Dict) -> str:
        """Get file content from repo data"""
        for file in repo_data.get("files", []):
            if file["path"] == file_path:
                return file["content"]
        return ""