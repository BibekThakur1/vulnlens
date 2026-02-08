"""AI-powered vulnerability reasoning agent using Claude"""

import json
from typing import Dict, List

from anthropic import Anthropic

from vulnlens.utils.config import VulnLensConfig
from vulnlens.utils.logger import setup_logger

logger = setup_logger(__name__)


class ReasoningAgent:
    """AI agent that reasons about security vulnerabilities"""
    
    def __init__(self, config: VulnLensConfig):
        self.config = config
        self.logger = setup_logger(__name__)
        
        # Initialize AI client
        if not config.anthropic_api_key:
            raise ValueError("ANTHROPIC_API_KEY not set. Please add it to .env file")
        
        self.client = Anthropic(api_key=config.anthropic_api_key)
    
    def analyze(self, context: Dict) -> List[Dict]:
        """
        Analyze code context and generate vulnerability hypotheses
        
        Args:
            context: Structured context from ContextBuilder
            
        Returns:
            List of vulnerability findings
        """
        self.logger.info("Starting AI vulnerability analysis...")
        
        vulnerabilities = []
        
        # Analyze critical files
        for file_data in context.get("code_samples", []):
            file_vulns = self._analyze_file(file_data, context["overview"])
            vulnerabilities.extend(file_vulns)
        
        # Analyze dependencies
        dep_vulns = self._analyze_dependencies(context.get("dependencies", []))
        vulnerabilities.extend(dep_vulns)
        
        # Analyze configurations
        config_vulns = self._analyze_configurations(context.get("configurations", []))
        vulnerabilities.extend(config_vulns)
        
        self.logger.info(f"AI analysis complete. Found {len(vulnerabilities)} potential vulnerabilities")
        
        return vulnerabilities
    
    def _analyze_file(self, file_data: Dict, overview: Dict) -> List[Dict]:
        """Analyze a single file for vulnerabilities"""
        
        prompt = self._build_analysis_prompt(file_data, overview)
        
        try:
            response = self.client.messages.create(
                model=self.config.ai_model,
                max_tokens=self.config.ai_max_tokens,
                temperature=self.config.ai_temperature,
                messages=[
                    {
                        "role": "user",
                        "content": prompt
                    }
                ]
            )
            
            # Parse AI response
            content = response.content[0].text
            vulnerabilities = self._parse_ai_response(content, file_data["path"])
            
            return vulnerabilities
            
        except Exception as e:
            self.logger.error(f"AI analysis failed for {file_data['path']}: {e}")
            return []
    
    def _build_analysis_prompt(self, file_data: Dict, overview: Dict) -> str:
        """Build comprehensive analysis prompt for Claude"""
        
        prompt = f"""You are an expert security auditor analyzing code for vulnerabilities.

**Application Context:**
- Languages: {', '.join(overview.get('languages', []))}
- Frameworks: {', '.join(overview.get('frameworks', []))}

**File Being Analyzed:**
- Path: {file_data['path']}
- Language: {file_data['language']}

**Code:**
```{file_data['language']}
{file_data['content']}
```

**Your Task:**
Analyze this code for security vulnerabilities. Focus on:

1. **Authentication & Authorization Issues**
   - Missing authentication checks
   - Broken access control
   - Insecure session management
   - JWT vulnerabilities

2. **Input Validation**
   - SQL/NoSQL injection
   - XSS (Cross-Site Scripting)
   - Command injection
   - Path traversal

3. **Configuration Issues**
   - Hardcoded secrets
   - Debug mode enabled
   - Insecure defaults
   - Missing security headers

4. **AI-Generated Code Patterns**
   - Incomplete security implementations
   - Copy-pasted vulnerable examples
   - Missing edge case handling

5. **Logic Flaws**
   - Race conditions
   - Business logic bypass
   - IDOR (Insecure Direct Object References)

**Output Format:**
For each vulnerability found, respond with a JSON array:
```json
[
  {{
    "title": "Brief vulnerability title",
    "severity": "critical|high|medium|low",
    "category": "injection|auth|config|logic|xss|etc",
    "cwe": "CWE-XXX",
    "description": "Detailed description of the vulnerability",
    "vulnerable_code": "The specific vulnerable code snippet",
    "line_number": "estimated line number or 'unknown'",
    "exploitation": "How an attacker could exploit this",
    "impact": "What damage could result",
    "fix": "Specific code fix with example",
    "confidence": 0.0-1.0
  }}
]
```

If NO vulnerabilities are found, return an empty array: []

Be precise and only report real vulnerabilities, not theoretical concerns.
"""
        
        return prompt
    
    def _parse_ai_response(self, content: str, file_path: str) -> List[Dict]:
        """Parse AI response into structured vulnerabilities"""
        
        try:
            # Extract JSON from response
            # Claude might wrap JSON in markdown code blocks
            if "```json" in content:
                json_start = content.find("```json") + 7
                json_end = content.find("```", json_start)
                json_str = content[json_start:json_end].strip()
            elif "```" in content:
                json_start = content.find("```") + 3
                json_end = content.find("```", json_start)
                json_str = content[json_start:json_end].strip()
            else:
                # Try to find JSON array directly
                json_start = content.find("[")
                json_end = content.rfind("]") + 1
                if json_start != -1 and json_end > json_start:
                    json_str = content[json_start:json_end]
                else:
                    return []
            
            vulnerabilities = json.loads(json_str)
            
            # Add file path to each vulnerability
            for vuln in vulnerabilities:
                vuln["file"] = file_path
                vuln["ai_generated"] = True
                
                # Ensure required fields exist
                vuln.setdefault("severity", "medium")
                vuln.setdefault("category", "unknown")
                vuln.setdefault("confidence", 0.7)
            
            return vulnerabilities
            
        except json.JSONDecodeError as e:
            self.logger.error(f"Failed to parse AI response as JSON: {e}")
            self.logger.debug(f"Response content: {content[:500]}")
            return []
        except Exception as e:
            self.logger.error(f"Error parsing AI response: {e}")
            return []
    
    def _analyze_dependencies(self, dependencies: List[Dict]) -> List[Dict]:
        """Analyze dependencies for known vulnerabilities"""
        
        vulnerabilities = []
        
        for dep_file in dependencies:
            prompt = f"""Analyze these project dependencies for known security vulnerabilities.

**Dependency File: {dep_file['file']}**
```
{dep_file['content']}
```

Identify:
1. Outdated packages with known CVEs
2. Packages with security advisories
3. Suspicious or unmaintained packages

Return JSON array of vulnerabilities found, or empty array if none:
```json
[
  {{
    "title": "Vulnerability title",
    "severity": "critical|high|medium|low",
    "category": "dependency",
    "package": "package-name",
    "description": "Description",
    "fix": "Update command or mitigation",
    "confidence": 0.8
  }}
]
```
"""
            
            try:
                response = self.client.messages.create(
                    model=self.config.ai_model,
                    max_tokens=2000,
                    messages=[{"role": "user", "content": prompt}]
                )
                
                content = response.content[0].text
                dep_vulns = self._parse_ai_response(content, dep_file['file'])
                vulnerabilities.extend(dep_vulns)
                
            except Exception as e:
                self.logger.error(f"Dependency analysis failed: {e}")
        
        return vulnerabilities
    
    def _analyze_configurations(self, configs: List[Dict]) -> List[Dict]:
        """Analyze configuration files for security issues"""
        
        vulnerabilities = []
        
        for config_file in configs:
            prompt = f"""Analyze this configuration file for security issues.

**File: {config_file['path']}**
```
{config_file['content']}
```

Look for:
1. Hardcoded secrets, API keys, passwords
2. Insecure settings (debug mode, weak crypto)
3. Overly permissive configurations
4. Missing security headers

Return JSON array:
```json
[
  {{
    "title": "Issue title",
    "severity": "critical|high|medium|low",
    "category": "config",
    "description": "What's wrong",
    "fix": "How to fix it",
    "confidence": 0.9
  }}
]
```
"""
            
            try:
                response = self.client.messages.create(
                    model=self.config.ai_model,
                    max_tokens=2000,
                    messages=[{"role": "user", "content": prompt}]
                )
                
                content = response.content[0].text
                config_vulns = self._parse_ai_response(content, config_file['path'])
                vulnerabilities.extend(config_vulns)
                
            except Exception as e:
                self.logger.error(f"Configuration analysis failed: {e}")
        
        return vulnerabilities