"""Repository analysis and code parsing"""

import os
import tempfile
from pathlib import Path
from typing import Dict, List, Optional

import git

from vulnlens.utils.config import VulnLensConfig
from vulnlens.utils.logger import setup_logger

logger = setup_logger(__name__)


class RepoAnalyzer:
    """Analyzes git repositories and local directories"""
    
    # Supported file extensions
    CODE_EXTENSIONS = {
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
        ".yaml": "yaml",
        ".yml": "yaml",
        ".json": "json",
        ".xml": "xml",
        ".sh": "shell",
        ".env": "env",
    }
    
    # Files to always ignore
    IGNORE_PATTERNS = {
        "node_modules",
        ".git",
        ".venv",
        "venv",
        "__pycache__",
        ".pytest_cache",
        "dist",
        "build",
        ".next",
        ".cache",
        "vendor",
    }
    
    def __init__(self, config: VulnLensConfig):
        self.config = config
        self.logger = setup_logger(__name__)
    
    def analyze(self, target: str) -> Dict:
        """
        Analyze a repository or directory
        
        Args:
            target: GitHub URL or local directory path
            
        Returns:
            Dictionary containing repository data
        """
        self.logger.info(f"Analyzing target: {target}")
        
        # Determine if target is URL or local path
        if self._is_git_url(target):
            repo_path = self._clone_repo(target)
            is_temp = True
        else:
            repo_path = Path(target).resolve()
            is_temp = False
        
        if not repo_path.exists():
            raise FileNotFoundError(f"Target not found: {target}")
        
        # Analyze repository
        try:
            repo_data = self._analyze_directory(repo_path)
            repo_data["target"] = target
            repo_data["is_git_repo"] = self._is_git_url(target)
            
            return repo_data
            
        finally:
            # Cleanup temp directory
            if is_temp:
                import shutil
                shutil.rmtree(repo_path, ignore_errors=True)
    
    def _is_git_url(self, target: str) -> bool:
        """Check if target is a git URL"""
        return target.startswith(("http://", "https://", "git@"))
    
    def _clone_repo(self, url: str) -> Path:
        """Clone git repository to temporary directory"""
        self.logger.info(f"Cloning repository: {url}")
        
        temp_dir = Path(tempfile.mkdtemp(prefix="vulnlens_"))
        
        try:
            git.Repo.clone_from(url, temp_dir, depth=1)
            self.logger.info(f"Repository cloned to: {temp_dir}")
            return temp_dir
        except Exception as e:
            self.logger.error(f"Failed to clone repository: {e}")
            raise
    
    def _analyze_directory(self, path: Path) -> Dict:
        """Analyze directory structure and files"""
        
        files = []
        languages = set()
        frameworks = set()
        total_size = 0
        
        for root, dirs, filenames in os.walk(path):
            # Filter out ignored directories
            dirs[:] = [d for d in dirs if d not in self.IGNORE_PATTERNS]
            
            for filename in filenames:
                file_path = Path(root) / filename
                
                # Skip if too large
                try:
                    file_size = file_path.stat().st_size
                    if file_size > self.config.max_file_size:
                        continue
                    
                    total_size += file_size
                    
                    # Check repo size limit
                    if total_size > self.config.max_repo_size:
                        self.logger.warning("Repository size limit exceeded")
                        break
                    
                except Exception:
                    continue
                
                # Get file extension
                ext = file_path.suffix.lower()
                
                if ext in self.CODE_EXTENSIONS:
                    language = self.CODE_EXTENSIONS[ext]
                    languages.add(language)
                    
                    # Read file content
                    try:
                        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                            content = f.read()
                        
                        # Detect frameworks
                        detected_frameworks = self._detect_frameworks(content, filename)
                        frameworks.update(detected_frameworks)
                        
                        files.append({
                            "path": str(file_path.relative_to(path)),
                            "language": language,
                            "size": file_size,
                            "content": content,
                            "frameworks": list(detected_frameworks),
                        })
                        
                    except Exception as e:
                        self.logger.debug(f"Could not read file {file_path}: {e}")
        
        return {
            "files": files,
            "languages": sorted(list(languages)),
            "frameworks": sorted(list(frameworks)),
            "total_files": len(files),
            "total_size": total_size,
        }
    
    def _detect_frameworks(self, content: str, filename: str) -> set:
        """Detect frameworks from file content"""
        frameworks = set()
        
        # JavaScript/TypeScript frameworks
        if "react" in content.lower() or "import React" in content:
            frameworks.add("React")
        if "vue" in content.lower() or "import Vue" in content:
            frameworks.add("Vue")
        if "express" in content.lower():
            frameworks.add("Express")
        if "next" in content.lower() or "next.config" in filename:
            frameworks.add("Next.js")
        
        # Python frameworks
        if "django" in content.lower() or "from django" in content:
            frameworks.add("Django")
        if "flask" in content.lower() or "from flask" in content:
            frameworks.add("Flask")
        if "fastapi" in content.lower() or "from fastapi" in content:
            frameworks.add("FastAPI")
        
        # Package files
        if filename == "package.json":
            import json
            try:
                data = json.loads(content)
                deps = {**data.get("dependencies", {}), **data.get("devDependencies", {})}
                for dep in deps:
                    if "react" in dep:
                        frameworks.add("React")
                    if "vue" in dep:
                        frameworks.add("Vue")
                    if "express" in dep:
                        frameworks.add("Express")
                    if "next" in dep:
                        frameworks.add("Next.js")
            except:
                pass
        
        return frameworks