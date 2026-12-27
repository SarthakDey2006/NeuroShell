"""Provider-independent embedding interfaces with local-first Ollama support."""

from __future__ import annotations

import json
import math
import os
import urllib.error
import urllib.parse
import urllib.request
from typing import Protocol, Sequence, runtime_checkable

from core.ai_engine import AIError, _gemini_client
from core.config import (
    LOCAL_EMBED_URL,
    OLLAMA_EMBED_TIMEOUT_SECONDS,
    get_cloud_embed_model,
    get_local_embed_model,
    get_timeout_seconds,
)


MAX_EMBED_BATCH = 64
MAX_RESPONSE_BYTES = 16 * 1024 * 1024
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


class EmbeddingError(RuntimeError):
    """Raised when embedding generation fails without leaking credentials."""


@runtime_checkable
class EmbeddingProvider(Protocol):
    provider_name: str
    model_name: str
    model_version: str

    def embed_texts(self, texts: Sequence[str]) -> list[tuple[float, ...]]:
        """Generate one finite float vector per input text."""


def _validate_vector(values: object) -> tuple[float, ...]:
    if not isinstance(values, (list, tuple)) or not values:
        raise EmbeddingError("Embedding provider returned an empty or invalid vector.")
    result: list[float] = []
    for item in values:
        if isinstance(item, bool) or not isinstance(item, (int, float)):
            raise EmbeddingError("Embedding vector must contain only numeric values.")
        number = float(item)
        if not math.isfinite(number):
            raise EmbeddingError("Embedding vector contains non-finite values.")
        result.append(number)
    return tuple(result)


def _validate_loopback_url(url: str) -> str:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in {"http", "https"} or (parsed.hostname or "").casefold() not in _LOOPBACK_HOSTS:
        raise EmbeddingError("Local Ollama embedding URL must target a loopback address.")
    return url


class OllamaEmbeddingProvider:
    """Local-only embedding provider calling Ollama's loopback HTTP API."""

    provider_name = "ollama"

    def __init__(
        self,
        *,
        model_name: str | None = None,
        model_version: str = "1",
        endpoint_url: str | None = None,
        timeout_seconds: float | None = None,
    ) -> None:
        self.model_name = (model_name or get_local_embed_model()).strip()
        self.model_version = model_version.strip() or "1"
        raw_url = (endpoint_url or os.getenv("OLLAMA_EMBED_URL", LOCAL_EMBED_URL)).strip()
        self.endpoint_url = _validate_loopback_url(raw_url)
        self.timeout_seconds = (
            get_timeout_seconds("OLLAMA_EMBED_TIMEOUT_SECONDS", OLLAMA_EMBED_TIMEOUT_SECONDS)
            if timeout_seconds is None
            else float(timeout_seconds)
        )
        if not math.isfinite(self.timeout_seconds) or self.timeout_seconds <= 0:
            raise EmbeddingError("Embedding timeout must be finite and greater than zero.")

    def embed_texts(self, texts: Sequence[str]) -> list[tuple[float, ...]]:
        if not texts:
            return []
        if len(texts) > MAX_EMBED_BATCH:
            vectors: list[tuple[float, ...]] = []
            for start in range(0, len(texts), MAX_EMBED_BATCH):
                vectors.extend(self.embed_texts(texts[start : start + MAX_EMBED_BATCH]))
            return vectors

        payload = json.dumps({"model": self.model_name, "input": list(texts)}).encode("utf-8")
        request = urllib.request.Request(
            self.endpoint_url,
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout_seconds) as response:
                raw = response.read(MAX_RESPONSE_BYTES + 1)
        except urllib.error.HTTPError as exc:
            raise EmbeddingError(
                f"Ollama embedding request failed (HTTP {exc.code}). Ensure model '{self.model_name}' is pulled locally."
            ) from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise EmbeddingError(
                f"Could not reach local Ollama embedding service ({type(exc).__name__})."
            ) from exc

        if len(raw) > MAX_RESPONSE_BYTES:
            raise EmbeddingError("Ollama embedding response exceeded the maximum allowed size.")
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise EmbeddingError("Ollama returned malformed JSON for embeddings.") from exc

        embeddings = data.get("embeddings") if isinstance(data, dict) else None
        if not isinstance(embeddings, list) or len(embeddings) != len(texts):
            raise EmbeddingError("Ollama embedding response count did not match input count.")
        return [_validate_vector(vec) for vec in embeddings]


class GeminiEmbeddingProvider:
    """Optional cloud embedding provider using google-genai (explicit opt-in only)."""

    provider_name = "gemini"

    def __init__(
        self,
        *,
        model_name: str | None = None,
        model_version: str = "1",
    ) -> None:
        self.model_name = (model_name or get_cloud_embed_model()).strip()
        self.model_version = model_version.strip() or "1"

    def embed_texts(self, texts: Sequence[str]) -> list[tuple[float, ...]]:
        if not texts:
            return []
        if len(texts) > MAX_EMBED_BATCH:
            vectors: list[tuple[float, ...]] = []
            for start in range(0, len(texts), MAX_EMBED_BATCH):
                vectors.extend(self.embed_texts(texts[start : start + MAX_EMBED_BATCH]))
            return vectors

        try:
            client = _gemini_client()
            response = client.models.embed_content(model=self.model_name, contents=list(texts))
        except AIError as exc:
            raise EmbeddingError(str(exc)) from exc
        except Exception as exc:
            raise EmbeddingError(
                f"Gemini embedding request failed ({type(exc).__name__}). Check network, quota, and model."
            ) from exc

        embeddings = getattr(response, "embeddings", None)
        if not isinstance(embeddings, list) or len(embeddings) != len(texts):
            raise EmbeddingError("Gemini embedding response count did not match input count.")
        vectors: list[tuple[float, ...]] = []
        for item in embeddings:
            values = getattr(item, "values", None)
            vectors.append(_validate_vector(values))
        return vectors


def create_embedding_provider(
    provider_name: str = "ollama",
    *,
    model_name: str | None = None,
    model_version: str = "1",
) -> EmbeddingProvider:
    """Instantiate a configured embedding provider (defaults to local Ollama)."""
    name = provider_name.strip().casefold()
    if name in {"ollama", "local"}:
        return OllamaEmbeddingProvider(model_name=model_name, model_version=model_version)
    if name in {"gemini", "cloud"}:
        return GeminiEmbeddingProvider(model_name=model_name, model_version=model_version)
    raise EmbeddingError(f"Unsupported embedding provider {provider_name!r}; expected 'ollama' or 'gemini'.")
