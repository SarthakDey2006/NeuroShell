"""Platform adapter selection for Windows, Linux, and honest fallback."""

from __future__ import annotations

import platform

from system_intelligence.platform_adapters.base import PlatformAdapter, UnsupportedPlatformAdapter
from system_intelligence.platform_adapters.linux import LinuxAdapter
from system_intelligence.platform_adapters.windows import WindowsAdapter


def get_platform_adapter(os_name: str | None = None) -> PlatformAdapter:
    detected = (os_name or platform.system() or "").casefold()
    if detected == "windows":
        return WindowsAdapter()
    if detected == "linux":
        return LinuxAdapter()
    return UnsupportedPlatformAdapter(os_name or platform.system() or "unknown")


__all__ = [
    "LinuxAdapter",
    "PlatformAdapter",
    "UnsupportedPlatformAdapter",
    "WindowsAdapter",
    "get_platform_adapter",
]
