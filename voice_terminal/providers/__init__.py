"""Speech-to-Text and Text-to-Speech provider exports."""

from __future__ import annotations

from voice_terminal.providers.base import STTProvider, TTSProvider
from voice_terminal.providers.cloud_stt import CloudSTTProvider, classify_gemini_error
from voice_terminal.providers.cloud_tts import CloudTTSProvider
from voice_terminal.providers.faster_whisper_stt import FasterWhisperSTTProvider
from voice_terminal.providers.local_stt import LocalSTTProvider
from voice_terminal.providers.local_tts import LocalTTSProvider

__all__ = [
    "CloudSTTProvider",
    "CloudTTSProvider",
    "FasterWhisperSTTProvider",
    "LocalSTTProvider",
    "LocalTTSProvider",
    "STTProvider",
    "TTSProvider",
    "classify_gemini_error",
]
