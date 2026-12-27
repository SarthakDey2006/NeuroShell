"""Platform audio adapter protocols and safe text-only fallback adapter."""

from __future__ import annotations

import threading
from typing import Protocol, runtime_checkable

from voice_terminal.models import AudioDeviceInfo, VoiceDeviceError


@runtime_checkable
class AudioInputStream(Protocol):
    """Streaming PCM input handle opened only during explicit capture."""

    @property
    def is_open(self) -> bool: ...

    def read_chunk(self, timeout_seconds: float) -> bytes: ...

    def close(self) -> None: ...


@runtime_checkable
class AudioPlatformAdapter(Protocol):
    """Platform-specific passive device discovery, capture, and playback adapter."""

    @property
    def platform_name(self) -> str: ...

    def list_input_devices(self) -> list[AudioDeviceInfo]: ...

    def list_output_devices(self) -> list[AudioDeviceInfo]: ...

    def open_input_stream(
        self,
        device_id: str | None,
        *,
        sample_rate_hz: int = 16_000,
        channels: int = 1,
        chunk_frames: int = 1_600,
    ) -> AudioInputStream: ...

    def play_wav_bytes(
        self,
        wav_bytes: bytes,
        *,
        device_id: str | None = None,
        cancel_event: threading.Event | None = None,
    ) -> bool: ...

    def stop_playback(self) -> None: ...


class UnsupportedAudioPlatformAdapter:
    """Fail-closed adapter for unsupported platforms enabling text-only fallback."""

    def __init__(self, platform_name: str = "unsupported") -> None:
        self._platform_name = platform_name

    @property
    def platform_name(self) -> str:
        return self._platform_name

    def list_input_devices(self) -> list[AudioDeviceInfo]:
        return []

    def list_output_devices(self) -> list[AudioDeviceInfo]:
        return []

    def open_input_stream(
        self,
        device_id: str | None,
        *,
        sample_rate_hz: int = 16_000,
        channels: int = 1,
        chunk_frames: int = 1_600,
    ) -> AudioInputStream:
        _ = (device_id, sample_rate_hz, channels, chunk_frames)
        raise VoiceDeviceError(
            f"Audio capture is unavailable on platform '{self._platform_name}'; text-only mode active."
        )

    def play_wav_bytes(
        self,
        wav_bytes: bytes,
        *,
        device_id: str | None = None,
        cancel_event: threading.Event | None = None,
    ) -> bool:
        _ = (wav_bytes, device_id, cancel_event)
        raise VoiceDeviceError(
            f"Audio playback is unavailable on platform '{self._platform_name}'; text-only mode active."
        )

    def stop_playback(self) -> None:
        return None
