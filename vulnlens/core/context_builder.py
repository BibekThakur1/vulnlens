"""Build AI context from repository data"""

from typing import Dict, List

from vulnlens.utils.config import VulnLensConfig
from vulnlens.utils.logger import setup_logger

logger = setup_logger(__name__)


class ContextBuilder:
    """Builds structured context for AI analysis"""
    
    def __init__(self, config: VulnLensConfig):
        self.config = config
        self.logger = setup_logger(__name__)
    
    def build(self, repo_data: Dict) -> Dict:
        """Build AI context from repository data"""
        self.logger.info("Building AI context...")
        
        context = {
            "overview": self._build_overview(repo_data),
            "security_critical_files": self._identify_critical_files(repo_data),
            "code_samples": self._extract_code_samples(repo_data),
            "dependencies": self._extract_dependencies(repo_data),
            "configurations": self._extract_configurations(repo_data),
        }
        
        return context
    
    def _build_overview(self, repo_data: Dict) -> Dict:
        """Build high-level overview"""
        return {
            "languages": repo_data.get("languages", []),
            "frameworks": repo_data.get("frameworks", []),
            "total_files": repo_data.get("total_files", 0),
            "total_size": repo_data.get("total_size", 0),
        }
    
    def _identify_critical_files(self, repo_data: Dict) -> List[Dict]:
        """Identify security-critical files"""
        critical_patterns = [
            "auth", "login", "password", "token", "jwt",
            "session", "cookie", "api", "route", "endpoint",
            "config", ".env", "secret", "key", "credential"
        ]
        
        critical_files = []
        
        for file in repo_data.get("files", []):
            path_lower = file["path"].lower()
            
            if any(pattern in path_lower for pattern in critical_patterns):
                critical_files.append({
                    "path": file["path"],
                    "language": file["language"],
                    "reason": "Contains security-critical patterns",
                })
        
        return critical_files[:20]
    
    def _extract_code_samples(self, repo_data: Dict) -> List[Dict]:
        """Extract relevant code samples for AI analysis"""
        samples = []
        
        for file in repo_data.get("files", []):
            if any(keyword in file["path"].lower() for keyword in ["auth", "api", "route", "controller"]):
                samples.append({
                    "path": file["path"],
                    "language": file["language"],
                    "content": file["content"][:5000],
                })
        
        return samples[:10]
    
    def _extract_dependencies(self, repo_data: Dict) -> List[str]:
        """Extract project dependencies"""
        dependencies = []
        
        for file in repo_data.get("files", []):
            filename = file["path"].split("/")[-1]
            
            if filename == "package.json":
                dependencies.append({
                    "file": "package.json",
                    "type": "npm",
                    "content": file["content"][:2000],
                })
            elif filename == "requirements.txt":
                dependencies.append({
                    "file": "requirements.txt",
                    "type": "pip",
                    "content": file["content"][:2000],
                })
            elif filename == "go.mod":
                dependencies.append({
                    "file": "go.mod",
                    "type": "go",
                    "content": file["content"][:2000],
                })
        
        return dependencies
    
    def _extract_configurations(self, repo_data: Dict) -> List[Dict]:
        """Extract configuration files"""
        configs = []
        
        for file in repo_data.get("files", []):
            if file["path"].endswith((".env", ".config.js", ".yaml", ".yml", "docker-compose.yml")):
                configs.append({
                    "path": file["path"],
                    "content": file["content"][:1000],
                })
        
        return configs