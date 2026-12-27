"""Deterministic voice mode-switch command parser."""

from __future__ import annotations

import re

from voice_terminal.models import STTMode


_DASH_RE = re.compile(r"[-–—]+")
_EDGE_PUNCT = ".,!?;:'\"()[]{}"

_LOCAL_PHRASES = (
    "use local recognition",
    "switch to local recognition",
    "switch to local mode",
    "use local mode",
    "switch to offline mode",
    "use offline mode",
    "use faster whisper",
    "switch to faster whisper",
    "use faster whisper mode",
    "switch to faster whisper mode",
    "use local stt",
    "switch to local stt",
)

_CLOUD_PHRASES = (
    "use gemini recognition",
    "switch to gemini recognition",
    "use gemini mode",
    "switch to gemini mode",
    "switch to gemini",
    "use cloud recognition",
    "switch to cloud recognition",
    "switch to cloud mode",
    "use cloud mode",
    "use cloud stt",
    "switch to cloud stt",
)

_AUTO_PHRASES = (
    "switch back to automatic mode",
    "switch to automatic mode",
    "use automatic mode",
    "use automatic recognition",
    "switch to automatic recognition",
    "switch to auto mode",
    "use auto mode",
    "use auto recognition",
    "switch back to auto mode",
    "automatic mode",
)

_MODE_PHRASES: dict[str, STTMode] = {
    **{phrase: STTMode.LOCAL for phrase in _LOCAL_PHRASES},
    **{phrase: STTMode.CLOUD for phrase in _CLOUD_PHRASES},
    **{phrase: STTMode.AUTO for phrase in _AUTO_PHRASES},
}


def _normalize_phrase(text: str) -> str:
    cleaned = _DASH_RE.sub(" ", text.strip().casefold())
    cleaned = cleaned.strip(_EDGE_PUNCT).strip()
    cleaned = " ".join(cleaned.split())
    if cleaned.startswith("please "):
        cleaned = cleaned[len("please "):].strip()
    if cleaned.endswith(" please"):
        cleaned = cleaned[: -len(" please")].strip()
    return cleaned.strip(_EDGE_PUNCT).strip()


def parse_voice_mode_switch(text: str) -> STTMode | None:
    """Return STTMode if text is an exact spoken mode-switch command, else None."""
    if not isinstance(text, str):
        return None
    normalized = _normalize_phrase(text)
    if not normalized:
        return None
    return _MODE_PHRASES.get(normalized)
