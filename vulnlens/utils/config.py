"""Configuration management for VulnLens"""

import os
from pathlib import Path
from typing import Optional

from dotenv import load_dotenv
from pydantic import BaseModel, Field


class VulnLensConfig(BaseModel):
    """VulnLens configuration"""
    
    # API Configuration
    anthropic_api_key: Optional[str] = Field(default=None)
    openai_api_key: Optional[str] = Field(default=None)
    gemini_api_key: Optional[str] = Field(default=None)
    ai_provider: str = Field(default="anthropic")
    ai_model: str = Field(default="claude-sonnet-4-20250514")
    ai_max_tokens: int = Field(default=4000)
    ai_temperature: float = Field(default=0.1)
    enable_fallback: bool = Field(default=True)
    
    # Scan Configuration
    scan_mode: str = Field(default="passive")
    scan_timeout: int = Field(default=300)
    max_file_size: int = Field(default=1048576)  # 1MB
    max_repo_size: int = Field(default=104857600)  # 100MB
    
    # Output Configuration
    output_format: str = Field(default="markdown")
    output_dir: str = Field(default="./reports")
    verbose: bool = Field(default=False)
    
    # Safety Configuration
    safe_mode: bool = Field(default=True)
    require_consent: bool = Field(default=True)
    rate_limit_enabled: bool = Field(default=True)
    max_scans_per_hour: int = Field(default=10)


def load_config() -> VulnLensConfig:
    """Load configuration from environment variables"""
    
    # Load .env file if it exists
    env_file = Path.cwd() / ".env"
    if env_file.exists():
        load_dotenv(env_file)
    
    return VulnLensConfig(
        anthropic_api_key=os.getenv("ANTHROPIC_API_KEY"),
        openai_api_key=os.getenv("OPENAI_API_KEY"),
        gemini_api_key=os.getenv("GEMINI_API_KEY"),
        ai_provider=os.getenv("AI_PROVIDER", "anthropic"),
        ai_model=os.getenv("AI_MODEL", "claude-sonnet-4-20250514"),
        ai_max_tokens=int(os.getenv("AI_MAX_TOKENS", "4000")),
        ai_temperature=float(os.getenv("AI_TEMPERATURE", "0.1")),
        enable_fallback=os.getenv("ENABLE_FALLBACK", "true").lower() == "true",
        scan_mode=os.getenv("SCAN_MODE", "passive"),
        scan_timeout=int(os.getenv("SCAN_TIMEOUT", "300")),
        max_file_size=int(os.getenv("MAX_FILE_SIZE", "1048576")),
        max_repo_size=int(os.getenv("MAX_REPO_SIZE", "104857600")),
        output_format=os.getenv("OUTPUT_FORMAT", "markdown"),
        output_dir=os.getenv("OUTPUT_DIR", "./reports"),
        verbose=os.getenv("VERBOSE", "false").lower() == "true",
        safe_mode=os.getenv("SAFE_MODE", "true").lower() == "true",
        require_consent=os.getenv("REQUIRE_CONSENT", "true").lower() == "true",
        rate_limit_enabled=os.getenv("RATE_LIMIT_ENABLED", "true").lower() == "true",
        max_scans_per_hour=int(os.getenv("MAX_SCANS_PER_HOUR", "10")),
    )