"""Minimal Gemini REST client. The API key travels only in a header and is never logged."""
from __future__ import annotations

import json

import httpx

ENDPOINT = "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
TIMEOUT = 30.0
_transport: httpx.BaseTransport | None = None      # tests inject a mock transport; production leaves this None


class AIProviderError(RuntimeError):
    """Provider unreachable, rejected the key, or returned something unusable. Message is safe to show."""


def generate(*, api_key: str, model: str, system: str, user: str, max_tokens: int) -> str:
    body = {
        "systemInstruction": {"parts": [{"text": system}]},
        "contents": [{"role": "user", "parts": [{"text": user}]}],
        "generationConfig": {"temperature": 0.1, "maxOutputTokens": max_tokens, "responseMimeType": "application/json"},
    }
    try:
        with httpx.Client(timeout=TIMEOUT, transport=_transport) as c:
            r = c.post(ENDPOINT.format(model=model), headers={"x-goog-api-key": api_key}, json=body)
    except httpx.HTTPError:
        raise AIProviderError("The AI provider could not be reached") from None
    if r.status_code in (400, 401, 403):
        raise AIProviderError("The AI provider rejected the request. Check the API key and model name in system configuration")
    if r.status_code == 429:
        raise AIProviderError("The AI provider rate limit was reached. Try again later")
    if r.status_code >= 400:
        raise AIProviderError(f"The AI provider returned an error ({r.status_code})")
    try:
        parts = r.json()["candidates"][0]["content"]["parts"]
        return "".join(p.get("text", "") for p in parts)
    except (KeyError, IndexError, TypeError, json.JSONDecodeError):
        raise AIProviderError("The AI provider returned an unexpected response") from None
