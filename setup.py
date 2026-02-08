"""Setup script for VulnLens"""

from setuptools import setup, find_packages
from pathlib import Path

# Read README
this_directory = Path(__file__).parent
long_description = (this_directory / "README.md").read_text() if (this_directory / "README.md").exists() else "VulnLens - AI-powered security auditor"

setup(
    name="vulnlens",
    version="0.1.0",
    description="AI-powered security auditor for web applications",
    long_description=long_description,
    long_description_content_type="text/markdown",
    author="VulnLens Team",
    author_email="contact@vulnlens.dev",
    url="https://github.com/YOUR_USERNAME/vulnlens",
    packages=find_packages(),
    include_package_data=True,
    install_requires=[
        "typer>=0.12.0",
        "rich>=13.7.0",
        "anthropic>=0.40.0",
        "gitpython>=3.1.40",
        "httpx>=0.27.0",
        "jinja2>=3.1.3",
        "python-dotenv>=1.0.0",
        "pydantic>=2.6.0",
        "aiofiles>=23.2.1",
        "pyyaml>=6.0.1",
    ],
    extras_require={
        "dev": [
            "pytest>=8.0.0",
            "pytest-asyncio>=0.23.0",
            "pytest-cov>=4.1.0",
            "black>=24.0.0",
            "isort>=5.13.0",
            "mypy>=1.8.0",
        ],
    },
    entry_points={
        "console_scripts": [
            "vulnlens=vulnlens.cli.main:app",
        ],
    },
    python_requires=">=3.11",
    classifiers=[
        "Development Status :: 3 - Alpha",
        "Intended Audience :: Developers",
        "Topic :: Security",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
    ],
)