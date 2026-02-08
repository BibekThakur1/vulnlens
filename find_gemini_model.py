"""Simple test to find working Gemini model"""
import os
import google.generativeai as genai

genai.configure(api_key=os.getenv("GEMINI_API_KEY"))

# Try different model names
models_to_try = [
    "gemini-pro",
    "gemini-1.5-pro",
    "gemini-1.5-flash",
    "models/gemini-pro",
    "models/gemini-1.5-pro",
    "models/gemini-1.5-flash",
]

for model_name in models_to_try:
    try:
        print(f"\nTrying: {model_name}")
        model = genai.GenerativeModel(model_name)
        response = model.generate_content("Say 'Hello!'")
        print(f"✅ SUCCESS with {model_name}")
        print(f"Response: {response.text}")
        break
    except Exception as e:
        print(f"❌ Failed: {str(e)[:100]}")
