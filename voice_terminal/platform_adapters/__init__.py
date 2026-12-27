"""Platform adapter factory for Voice Terminal."""

from __future__ import annotations

import sys

from voice_terminal.platform_adapters.base import (
    AudioInputStream,
    AudioPlatformAdapter,
    UnsupportedAudioPlatformAdapter,
)
from voice_terminal.platform_adapters.linux import LinuxAudioAdapter
from voice_terminal.platform_adapters.windows import WindowsAudioAdapter


def get_audio_platform_adapter(platform_name: str | None = None) -> AudioPlatformAdapter:
    """Return the appropriate platform adapter (falling back safely on unsupported OSes)."""
    target = (platform_name or sys.platform).strip().casefold()
    if target.startswith("win"):
        return WindowsAudioAdapter()
    if target.startswith("linux"):
        return LinuxAudioAdapter()
    return UnsupportedAudioPlatformAdapter(target or "unknown")


__all__ = [
    "AudioInputStream",
    "AudioPlatformAdapter",
    "LinuxAudioAdapter",
    "UnsupportedAudioPlatformAdapter",
    "WindowsAudioAdapter",
    "get_audio_platform_adapter",
]
