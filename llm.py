"""
llm.py — Unified LLM client using OpenRouter API.
Drop-in for both triage (nuclei.py) and report generation (bug_report.py).

Free models on OpenRouter (no credit card required):
  - meta-llama/llama-3.1-8b-instruct:free
  - meta-llama/llama-3.2-11b-vision-instruct:free
  - google/gemma-2-9b-it:free
  - mistralai/mistral-7b-instruct:free
  - qwen/qwen-2.5-72b-instruct:free     ← best free option for this use case
  - deepseek/deepseek-r1:free            ← strong reasoning, good for triage

Get your free key at: https://openrouter.ai/keys
"""

import os
import json
import requests
import logging

logger = logging.getLogger(__name__)

OPENROUTER_API_URL = "https://openrouter.ai/api/v1/chat/completions"

# Best free model for security analysis — change here to switch globally
DEFAULT_FREE_MODEL = "qwen/qwen-2.5-72b-instruct:free"

# Fallback chain if primary model is unavailable
FREE_MODEL_FALLBACKS = [
    "qwen/qwen-2.5-72b-instruct:free",
    "deepseek/deepseek-r1:free",
    "meta-llama/llama-3.1-8b-instruct:free",
    "mistralai/mistral-7b-instruct:free",
]


def chat(prompt: str, system: str = "", model: str = None, max_tokens: int = 2000) -> str:
    """
    Send a chat message via OpenRouter. Returns response text.
    Uses OPENROUTER_API_KEY env variable.

    Args:
        prompt     : User message
        system     : System prompt (optional)
        model      : Model string (defaults to DEFAULT_FREE_MODEL)
        max_tokens : Max response length
    """
    api_key = os.environ.get("OPENROUTER_API_KEY", "")
    if not api_key:
        raise EnvironmentError(
            "\nOPENROUTER_API_KEY not set.\n"
            "Get a free key at https://openrouter.ai/keys\n"
            "Then: export OPENROUTER_API_KEY=sk-or-..."
        )

    model = model or DEFAULT_FREE_MODEL
    messages = []
    if system:
        messages.append({"role": "system", "content": system})
    messages.append({"role": "user", "content": prompt})

    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
        "HTTP-Referer": "https://github.com/bounty-agent",  # Optional but good practice
        "X-Title": "Bug Bounty Agent",
    }

    payload = {
        "model": model,
        "messages": messages,
        "max_tokens": max_tokens,
        "temperature": 0.2,  # Low temp for consistent security analysis
    }

    # Try model fallback chain
    models_to_try = [model] + [m for m in FREE_MODEL_FALLBACKS if m != model]

    for attempt_model in models_to_try:
        try:
            payload["model"] = attempt_model
            resp = requests.post(
                OPENROUTER_API_URL,
                headers=headers,
                json=payload,
                timeout=60,
            )
            resp.raise_for_status()
            data = resp.json()

            if "error" in data:
                logger.warning(f"[llm] {attempt_model} error: {data['error']} — trying next model")
                continue

            text = data["choices"][0]["message"]["content"]
            if attempt_model != model:
                logger.info(f"[llm] Used fallback model: {attempt_model}")
            return text

        except requests.exceptions.HTTPError as e:
            if resp.status_code == 429:
                logger.warning(f"[llm] Rate limit on {attempt_model} — trying next")
                continue
            logger.error(f"[llm] HTTP {resp.status_code}: {e}")
            continue
        except Exception as e:
            logger.error(f"[llm] Error with {attempt_model}: {e}")
            continue

    raise RuntimeError("All OpenRouter models failed. Check your API key and rate limits.")


def list_free_models() -> list:
    """Fetch current list of free models from OpenRouter."""
    try:
        r = requests.get("https://openrouter.ai/api/v1/models", timeout=15)
        models = r.json().get("data", [])
        free = [
            {
                "id": m["id"],
                "name": m.get("name", ""),
                "context": m.get("context_length", 0),
            }
            for m in models
            if m.get("pricing", {}).get("prompt") == "0"
        ]
        return sorted(free, key=lambda x: x["context"], reverse=True)
    except Exception as e:
        logger.error(f"[llm] Could not fetch model list: {e}")
        return []
