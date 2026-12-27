"""Passive audio device discovery, selection, and default-change tracking."""

from __future__ import annotations

import threading

from voice_terminal.models import (
    AudioDeviceInfo,
    AudioDeviceKind,
    VoiceDeviceError,
)
from voice_terminal.platform_adapters.base import AudioPlatformAdapter


class AudioDeviceManager:
    """Manages passive device enumeration, explicit selection, and default-change alerts."""

    def __init__(self, adapter: AudioPlatformAdapter) -> None:
        self._adapter = adapter
        self._lock = threading.RLock()
        self._last_default_input_id: str | None = None
        self._last_default_output_id: str | None = None

    @property
    def adapter(self) -> AudioPlatformAdapter:
        return self._adapter

    def discover_devices(self) -> tuple[list[AudioDeviceInfo], list[AudioDeviceInfo]]:
        """Discover input and output devices passively without activating the microphone."""
        inputs = list(self._adapter.list_input_devices())
        outputs = list(self._adapter.list_output_devices())
        return inputs, outputs

    def select_input_device(self, device_id: str) -> AudioDeviceInfo:
        if not isinstance(device_id, str) or not device_id.strip():
            raise VoiceDeviceError("Input device_id must be a non-empty string.")
        target = device_id.strip()
        for dev in self._adapter.list_input_devices():
            if dev.device_id == target and dev.available:
                return dev
        raise VoiceDeviceError(
            f"Selected input device '{target}' was not found or is disconnected."
        )

    def select_output_device(self, device_id: str) -> AudioDeviceInfo:
        if not isinstance(device_id, str) or not device_id.strip():
            raise VoiceDeviceError("Output device_id must be a non-empty string.")
        target = device_id.strip()
        for dev in self._adapter.list_output_devices():
            if dev.device_id == target and dev.available:
                return dev
        raise VoiceDeviceError(
            f"Selected output device '{target}' was not found or is disconnected."
        )

    @staticmethod
    def _pick_default(devices: list[AudioDeviceInfo]) -> AudioDeviceInfo | None:
        available = [d for d in devices if d.available]
        if not available:
            return None
        for dev in available:
            if dev.is_default:
                return dev
        return available[0]

    def resolve_active_input_device(
        self,
        configured_id: str = "",
    ) -> tuple[AudioDeviceInfo | None, str | None]:
        """Resolve active input device without silently switching away from an explicit ID."""
        inputs = list(self._adapter.list_input_devices())
        configured = (configured_id or "").strip()

        if configured:
            for dev in inputs:
                if dev.device_id == configured and dev.available:
                    return dev, None
            raise VoiceDeviceError(
                f"Configured input device '{configured}' is missing or disconnected. "
                "Refusing to silently switch microphones; select another device or clear voice.input_device_id."
            )

        default_dev = self._pick_default(inputs)
        if default_dev is None:
            return None, "No microphone found; text-only mode active."

        with self._lock:
            prev_id = self._last_default_input_id
            self._last_default_input_id = default_dev.device_id
        if prev_id is not None and prev_id != default_dev.device_id:
            return (
                default_dev,
                f"OS default input device changed from '{prev_id}' to '{default_dev.name}' ({default_dev.device_id}).",
            )
        return default_dev, None

    def resolve_active_output_device(
        self,
        configured_id: str = "",
    ) -> tuple[AudioDeviceInfo | None, str | None]:
        """Resolve active output device without silently switching away from an explicit ID."""
        outputs = list(self._adapter.list_output_devices())
        configured = (configured_id or "").strip()

        if configured:
            for dev in outputs:
                if dev.device_id == configured and dev.available:
                    return dev, None
            raise VoiceDeviceError(
                f"Configured output device '{configured}' is missing or disconnected. "
                "Refusing to silently switch speakers; select another device or clear voice.output_device_id."
            )

        default_dev = self._pick_default(outputs)
        if default_dev is None:
            return None, "No output device found; text-only mode active."

        with self._lock:
            prev_id = self._last_default_output_id
            self._last_default_output_id = default_dev.device_id
        if prev_id is not None and prev_id != default_dev.device_id:
            return (
                default_dev,
                f"OS default output device changed from '{prev_id}' to '{default_dev.name}' ({default_dev.device_id}).",
            )
        return default_dev, None

    def check_device_health(
        self,
        expected_device_id: str,
        kind: AudioDeviceKind,
    ) -> tuple[bool, str]:
        """Check whether the expected device is still available or if OS default changed."""
        devices = (
            list(self._adapter.list_input_devices())
            if kind == AudioDeviceKind.INPUT
            else list(self._adapter.list_output_devices())
        )
        expected = (expected_device_id or "").strip()

        if expected:
            for dev in devices:
                if dev.device_id == expected and dev.available:
                    return True, "ok"
            return (
                False,
                f"Selected {kind.value} device '{expected}' is disconnected or unavailable.",
            )

        default_dev = self._pick_default(devices)
        if default_dev is None:
            return False, f"No {kind.value} device available; text-only mode active."

        with self._lock:
            if kind == AudioDeviceKind.INPUT:
                prev_id = self._last_default_input_id
                self._last_default_input_id = default_dev.device_id
            else:
                prev_id = self._last_default_output_id
                self._last_default_output_id = default_dev.device_id

        if prev_id is not None and prev_id != default_dev.device_id:
            return (
                False,
                f"OS default {kind.value} device changed from '{prev_id}' to '{default_dev.name}' ({default_dev.device_id}).",
            )
        return True, "ok"
