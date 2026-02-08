"""AI client with automatic provider fallback support"""

import os
from typing import Optional, Dict, Any, List
from enum import Enum

from vulnlens.utils.config import VulnLensConfig
from vulnlens.utils.logger import setup_logger


class AIProvider(Enum):
    """Supported AI providers"""
    ANTHROPIC = "anthropic"
    GEMINI = "gemini"
    OPENAI = "openai"


class AIClient:
    """
    Unified AI client with automatic fallback support.
    
    If the primary provider fails (rate limit, API error, etc.),
    automatically falls back to alternative providers.
    """
    
    def __init__(self, config: VulnLensConfig):
        """
        Initialize AI client
        
        Args:
            config: VulnLens configuration
        """
        self.config = config
        self.logger = setup_logger(__name__)
        self.current_provider = config.ai_provider
        
        # Initialize clients
        self._anthropic_client = None
        self._gemini_client = None
        self._openai_client = None
        
        self._initialize_clients()
    
    def _initialize_clients(self):
        """Initialize available AI provider clients"""
        
        # Initialize Anthropic
        if self.config.anthropic_api_key:
            try:
                import anthropic
                self._anthropic_client = anthropic.Anthropic(
                    api_key=self.config.anthropic_api_key
                )
                self.logger.info("Anthropic client initialized")
            except Exception as e:
                self.logger.warning(f"Failed to initialize Anthropic client: {e}")
        
        # Initialize Gemini
        if self.config.gemini_api_key:
            try:
                import google.generativeai as genai
                genai.configure(api_key=self.config.gemini_api_key)
                self._gemini_client = genai.GenerativeModel('gemini-1.5-flash')
                self.logger.info("Gemini client initialized")
            except Exception as e:
                self.logger.warning(f"Failed to initialize Gemini client: {e}")
        
        # Initialize OpenAI (if needed in future)
        if self.config.openai_api_key:
            try:
                import openai
                self._openai_client = openai.OpenAI(
                    api_key=self.config.openai_api_key
                )
                self.logger.info("OpenAI client initialized")
            except Exception as e:
                self.logger.warning(f"Failed to initialize OpenAI client: {e}")
    
    def generate(
        self,
        prompt: str,
        system_prompt: Optional[str] = None,
        max_tokens: Optional[int] = None,
        temperature: Optional[float] = None,
    ) -> str:
        """
        Generate AI response with automatic fallback
        
        Args:
            prompt: User prompt
            system_prompt: Optional system prompt
            max_tokens: Maximum tokens to generate
            temperature: Temperature for generation
            
        Returns:
            Generated text response
            
        Raises:
            Exception: If all providers fail
        """
        max_tokens = max_tokens or self.config.ai_max_tokens
        temperature = temperature or self.config.ai_temperature
        
        # Try primary provider
        try:
            return self._generate_with_provider(
                self.current_provider,
                prompt,
                system_prompt,
                max_tokens,
                temperature
            )
        except Exception as e:
            self.logger.warning(f"Primary provider {self.current_provider} failed: {e}")
            
            # Try fallback if enabled
            if self.config.enable_fallback:
                return self._try_fallback(prompt, system_prompt, max_tokens, temperature)
            else:
                raise
    
    def _try_fallback(
        self,
        prompt: str,
        system_prompt: Optional[str],
        max_tokens: int,
        temperature: float
    ) -> str:
        """Try fallback providers"""
        
        # Define fallback order
        fallback_order = []
        
        if self.current_provider != "gemini" and self._gemini_client:
            fallback_order.append("gemini")
        
        if self.current_provider != "anthropic" and self._anthropic_client:
            fallback_order.append("anthropic")
        
        if self.current_provider != "openai" and self._openai_client:
            fallback_order.append("openai")
        
        # Try each fallback
        for provider in fallback_order:
            try:
                self.logger.info(f"Trying fallback provider: {provider}")
                response = self._generate_with_provider(
                    provider,
                    prompt,
                    system_prompt,
                    max_tokens,
                    temperature
                )
                self.logger.info(f"Fallback to {provider} successful")
                return response
            except Exception as e:
                self.logger.warning(f"Fallback provider {provider} failed: {e}")
        
        raise Exception("All AI providers failed")
    
    def _generate_with_provider(
        self,
        provider: str,
        prompt: str,
        system_prompt: Optional[str],
        max_tokens: int,
        temperature: float
    ) -> str:
        """Generate response with specific provider"""
        
        if provider == "anthropic":
            return self._generate_anthropic(prompt, system_prompt, max_tokens, temperature)
        elif provider == "gemini":
            return self._generate_gemini(prompt, system_prompt, max_tokens, temperature)
        elif provider == "openai":
            return self._generate_openai(prompt, system_prompt, max_tokens, temperature)
        else:
            raise ValueError(f"Unknown provider: {provider}")
    
    def _generate_anthropic(
        self,
        prompt: str,
        system_prompt: Optional[str],
        max_tokens: int,
        temperature: float
    ) -> str:
        """Generate with Anthropic Claude"""
        
        if not self._anthropic_client:
            raise Exception("Anthropic client not initialized")
        
        messages = [{"role": "user", "content": prompt}]
        
        kwargs = {
            "model": self.config.ai_model,
            "max_tokens": max_tokens,
            "temperature": temperature,
            "messages": messages,
        }
        
        if system_prompt:
            kwargs["system"] = system_prompt
        
        response = self._anthropic_client.messages.create(**kwargs)
        return response.content[0].text
    
    def _generate_gemini(
        self,
        prompt: str,
        system_prompt: Optional[str],
        max_tokens: int,
        temperature: float
    ) -> str:
        """Generate with Google Gemini"""
        
        if not self._gemini_client:
            raise Exception("Gemini client not initialized")
        
        # Combine system prompt and user prompt for Gemini
        full_prompt = prompt
        if system_prompt:
            full_prompt = f"{system_prompt}\n\n{prompt}"
        
        response = self._gemini_client.generate_content(
            full_prompt,
            generation_config={
                "max_output_tokens": max_tokens,
                "temperature": temperature,
            }
        )
        
        return response.text
    
    def _generate_openai(
        self,
        prompt: str,
        system_prompt: Optional[str],
        max_tokens: int,
        temperature: float
    ) -> str:
        """Generate with OpenAI GPT"""
        
        if not self._openai_client:
            raise Exception("OpenAI client not initialized")
        
        messages = []
        if system_prompt:
            messages.append({"role": "system", "content": system_prompt})
        messages.append({"role": "user", "content": prompt})
        
        response = self._openai_client.chat.completions.create(
            model="gpt-4",
            messages=messages,
            max_tokens=max_tokens,
            temperature=temperature,
        )
        
        return response.choices[0].message.content
