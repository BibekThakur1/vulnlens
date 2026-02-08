"""Test script to verify AI client fallback mechanism"""

import os
import sys
from pathlib import Path

# Add project to path
project_root = Path(__file__).parent
sys.path.insert(0, str(project_root))

from vulnlens.utils.config import load_config
from vulnlens.utils.ai_client import AIClient


def test_ai_client():
    """Test AI client with fallback"""
    
    print("=" * 60)
    print("Testing VulnLens AI Client with Fallback")
    print("=" * 60)
    
    # Load configuration
    print("\n1. Loading configuration...")
    config = load_config()
    
    print(f"   ✓ Primary provider: {config.ai_provider}")
    print(f"   ✓ Fallback enabled: {config.enable_fallback}")
    print(f"   ✓ Anthropic API key: {'Set' if config.anthropic_api_key else 'Not set'}")
    print(f"   ✓ Gemini API key: {'Set' if config.gemini_api_key else 'Not set'}")
    
    # Initialize AI client
    print("\n2. Initializing AI client...")
    try:
        client = AIClient(config)
        print("   ✓ AI client initialized successfully")
    except Exception as e:
        print(f"   ✗ Failed to initialize AI client: {e}")
        return False
    
    # Test simple generation
    print("\n3. Testing AI generation...")
    test_prompt = "Say 'Hello from VulnLens!' and nothing else."
    
    try:
        response = client.generate(
            prompt=test_prompt,
            max_tokens=50,
            temperature=0.1
        )
        print(f"   ✓ Response received: {response[:100]}...")
        print(f"\n   Full response:\n   {response}\n")
        return True
    except Exception as e:
        print(f"   ✗ Generation failed: {e}")
        import traceback
        traceback.print_exc()
        return False


def test_fallback_mechanism():
    """Test fallback by simulating primary provider failure"""
    
    print("\n" + "=" * 60)
    print("Testing Fallback Mechanism")
    print("=" * 60)
    
    config = load_config()
    
    # Test with invalid Anthropic key to trigger fallback
    print("\n1. Simulating Anthropic failure (invalid key)...")
    original_key = config.anthropic_api_key
    config.anthropic_api_key = "invalid-key-to-trigger-fallback"
    config.ai_provider = "anthropic"
    config.enable_fallback = True
    
    try:
        client = AIClient(config)
        response = client.generate(
            prompt="Say 'Fallback successful!' and nothing else.",
            max_tokens=50,
            temperature=0.1
        )
        print(f"   ✓ Fallback worked! Response: {response[:100]}...")
        return True
    except Exception as e:
        print(f"   ✗ Fallback failed: {e}")
        return False


if __name__ == "__main__":
    print("\n🔍 VulnLens AI Client Test Suite\n")
    
    # Test 1: Normal operation
    test1_passed = test_ai_client()
    
    # Test 2: Fallback mechanism
    test2_passed = test_fallback_mechanism()
    
    # Summary
    print("\n" + "=" * 60)
    print("Test Summary")
    print("=" * 60)
    print(f"Normal Operation: {'✅ PASSED' if test1_passed else '❌ FAILED'}")
    print(f"Fallback Mechanism: {'✅ PASSED' if test2_passed else '❌ FAILED'}")
    print("=" * 60)
    
    sys.exit(0 if (test1_passed and test2_passed) else 1)
