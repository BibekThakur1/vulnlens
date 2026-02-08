"""Basic tests for VulnLens"""

import pytest
from pathlib import Path

from vulnlens.utils.config import load_config, VulnLensConfig
from vulnlens.core.repo_analyzer import RepoAnalyzer


def test_config_loading():
    """Test configuration loading"""
    config = VulnLensConfig()
    assert config.ai_provider == "anthropic"
    assert config.scan_mode == "passive"


def test_repo_analyzer_init():
    """Test RepoAnalyzer initialization"""
    config = VulnLensConfig()
    analyzer = RepoAnalyzer(config)
    assert analyzer is not None


def test_code_extension_detection():
    """Test file extension detection"""
    analyzer = RepoAnalyzer(VulnLensConfig())
    
    assert analyzer.CODE_EXTENSIONS[".py"] == "python"
    assert analyzer.CODE_EXTENSIONS[".js"] == "javascript"
    assert analyzer.CODE_EXTENSIONS[".go"] == "go"


@pytest.mark.skipif(not Path("examples/vulnerable-app").exists(), 
                    reason="Example app not found")
def test_analyze_local_directory():
    """Test analyzing local directory"""
    config = VulnLensConfig()
    analyzer = RepoAnalyzer(config)
    
    result = analyzer.analyze("examples/vulnerable-app")
    
    assert "files" in result
    assert "languages" in result
    assert len(result["files"]) > 0