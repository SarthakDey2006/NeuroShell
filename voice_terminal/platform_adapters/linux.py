"""Linux ALSA/PulseAudio adapter using validated argv and safe executable resolution."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import threading
import time
from pathlib import Path
from typing import Callable

from core.process_runner import build_safe_subprocess_env, resolve_safe_executable, run_process
from voice_terminal.models import (
    AudioDeviceInfo,
    AudioDeviceKind,
    VoiceCaptureError,
    VoiceDeviceError,
    VoiceProcessingError,
)


_DEVICE_ID_RE = re.compile(r"^[A-Za-z0-9._:@,/=-]{1,128}$")
_ALSA_CARD_LINE_RE = re.compile(r"^\s*(\d+)\s+\[([^\]]+)\]:\s*(.+)$")
_ARECORD_CARD_RE = re.compile(r"^card\s+(\d+):\s*([^\s\[]+)\s*\[([^\]]+)\],\s*device\s+(\d+):\s*([^\[]+)\[([^\]]+)\]")


def validate_linux_device_id(device_id: str | None) -> str | None:
    """Validate a Linux ALSA/Pulse device_id against a strict allowlist (prevents flag injection)."""
    if device_id is None or device_id == "":
        return None
    if not isinstance(device_id, str):
        raise VoiceDeviceError("Linux audio device_id must be a string.")
    if "\x00" in device_id or device_id.startswith("-"):
        raise VoiceDeviceError(f"Unsafe Linux audio device_id rejected: '{device_id}'.")
    if not _DEVICE_ID_RE.fullmatch(device_id):
        raise VoiceDeviceError(
            f"Invalid Linux audio device_id '{device_id}'; disallowed whitespace or characters."
        )
    return device_id


class LinuxAudioInputStream:
    """Bounded subprocess stdout PCM reader (arecord/parecord) with shell=False."""

    def __init__(
        self,
        argv: list[str],
        *,
        chunk_bytes: int,
    ) -> None:
        self._chunk_bytes = max(320, int(chunk_bytes))
        self._closed = False
        self._lock = threading.Lock()
        try:
            self._process = subprocess.Popen(
                argv,
                shell=False,
                env=build_safe_subprocess_env(),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=(os.name != "nt"),
            )
        except OSError as exc:
            raise VoiceCaptureError(f"Failed to start Linux audio capture process: {exc}") from exc

    @property
    def is_open(self) -> bool:
        return not self._closed and self._process.poll() is None

    def read_chunk(self, timeout_seconds: float) -> bytes:
        _ = timeout_seconds
        if self._closed or self._process.stdout is None:
            return b""
        data = self._process.stdout.read(self._chunk_bytes)
        return data if data else b""

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
        if self._process.poll() is None:
            try:
                self._process.terminate()
                self._process.wait(timeout=1.0)
            except (OSError, subprocess.TimeoutExpired):
                try:
                    self._process.kill()
                    self._process.wait(timeout=1.0)
                except (OSError, subprocess.TimeoutExpired):
                    pass
        for pipe in (self._process.stdout, self._process.stderr):
            if pipe is not None:
                try:
                    pipe.close()
                except OSError:
                    pass


class LinuxAudioAdapter:
    """Linux ALSA/PulseAudio adapter using resolve_safe_executable and shell=False."""

    def __init__(
        self,
        *,
        which_fn: Callable[..., str | None] = shutil.which,
        proc_cards_path: str | os.PathLike[str] = "/proc/asound/cards",
    ) -> None:
        self._which_fn = which_fn
        self._proc_cards_path = Path(proc_cards_path)
        self._playback_lock = threading.Lock()
        self._active_play_proc: subprocess.Popen[bytes] | None = None
        self._stop_playback_event = threading.Event()

    @property
    def platform_name(self) -> str:
        return "linux-alsa-pulse"

    def _resolve_bin(self, name: str) -> str | None:
        return resolve_safe_executable(name, which_fn=self._which_fn)

    def _parse_proc_cards(self, kind: AudioDeviceKind) -> list[AudioDeviceInfo]:
        if not self._proc_cards_path.is_file():
            return []
        try:
            text = self._proc_cards_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return []
        devices: list[AudioDeviceInfo] = []
        for line in text.splitlines():
            match = _ALSA_CARD_LINE_RE.match(line)
            if match:
                card_idx, short_name, long_name = match.groups()
                dev_id = f"hw:{card_idx},0"
                devices.append(
                    AudioDeviceInfo(
                        device_id=dev_id,
                        name=f"{short_name.strip()}: {long_name.strip()}",
                        kind=kind,
                        is_default=(len(devices) == 0),
                        supported_sample_rates=(16_000, 44_100, 48_000),
                        max_channels=1 if kind == AudioDeviceKind.INPUT else 2,
                        backend="proc-asound",
                        available=True,
                    )
                )
        return devices

    def _query_alsa_devices(self, binary: str, kind: AudioDeviceKind) -> list[AudioDeviceInfo]:
        exe = self._resolve_bin(binary)
        if not exe:
            return []
        try:
            res = run_process([exe, "-l"], timeout=5.0, capture_output=True)
        except Exception:
            return []
        if res.returncode != 0:
            return []
        devices: list[AudioDeviceInfo] = []
        for line in res.stdout.splitlines():
            match = _ARECORD_CARD_RE.match(line.strip())
            if match:
                card_num, _card_id, card_name, dev_num, _dev_id, dev_name = match.groups()
                devices.append(
                    AudioDeviceInfo(
                        device_id=f"plughw:{card_num},{dev_num}",
                        name=f"{card_name.strip()} - {dev_name.strip()}",
                        kind=kind,
                        is_default=(len(devices) == 0),
                        supported_sample_rates=(16_000, 44_100, 48_000),
                        max_channels=1 if kind == AudioDeviceKind.INPUT else 2,
                        backend=binary,
                        available=True,
                    )
                )
        return devices

    def _query_pactl_devices(self, kind: AudioDeviceKind) -> list[AudioDeviceInfo]:
        exe = self._resolve_bin("pactl")
        if not exe:
            return []
        target = "sources" if kind == AudioDeviceKind.INPUT else "sinks"
        try:
            res = run_process([exe, "list", "short", target], timeout=5.0, capture_output=True)
        except Exception:
            return []
        if res.returncode != 0:
            return []
        devices: list[AudioDeviceInfo] = []
        for line in res.stdout.splitlines():
            parts = line.split("\t")
            if len(parts) < 2:
                continue
            name = parts[1].strip()
            try:
                validated = validate_linux_device_id(name)
            except VoiceDeviceError:
                continue
            if validated:
                devices.append(
                    AudioDeviceInfo(
                        device_id=validated,
                        name=validated,
                        kind=kind,
                        is_default=(len(devices) == 0),
                        supported_sample_rates=(16_000, 44_100, 48_000),
                        max_channels=1 if kind == AudioDeviceKind.INPUT else 2,
                        backend="pulseaudio",
                        available=True,
                    )
                )
        return devices

    def list_input_devices(self) -> list[AudioDeviceInfo]:
        devices = self._query_alsa_devices("arecord", AudioDeviceKind.INPUT)
        if not devices:
            devices = self._query_pactl_devices(AudioDeviceKind.INPUT)
        if not devices:
            devices = self._parse_proc_cards(AudioDeviceKind.INPUT)
        return devices

    def list_output_devices(self) -> list[AudioDeviceInfo]:
        devices = self._query_alsa_devices("aplay", AudioDeviceKind.OUTPUT)
        if not devices:
            devices = self._query_pactl_devices(AudioDeviceKind.OUTPUT)
        if not devices:
            devices = self._parse_proc_cards(AudioDeviceKind.OUTPUT)
        return devices

    def open_input_stream(
        self,
        device_id: str | None,
        *,
        sample_rate_hz: int = 16_000,
        channels: int = 1,
        chunk_frames: int = 1_600,
    ) -> LinuxAudioInputStream:
        validated_id = validate_linux_device_id(device_id)
        arecord = self._resolve_bin("arecord")
        parecord = self._resolve_bin("parecord")
        chunk_bytes = max(320, int(chunk_frames) * int(channels) * 2)

        if arecord:
            argv = [
                arecord,
                "-q",
                "-f",
                "S16_LE",
                "-r",
                str(int(sample_rate_hz)),
                "-c",
                str(int(channels)),
                "-t",
                "raw",
            ]
            if validated_id is not None:
                argv.append(f"--device={validated_id}")
            return LinuxAudioInputStream(argv, chunk_bytes=chunk_bytes)

        if parecord:
            argv = [
                parecord,
                "--raw",
                "--format=s16le",
                f"--rate={int(sample_rate_hz)}",
                f"--channels={int(channels)}",
            ]
            if validated_id is not None:
                argv.append(f"--device={validated_id}")
            return LinuxAudioInputStream(argv, chunk_bytes=chunk_bytes)

        raise VoiceDeviceError("Neither 'arecord' nor 'parecord' is installed; text-only mode active.")

    def play_wav_bytes(
        self,
        wav_bytes: bytes,
        *,
        device_id: str | None = None,
        cancel_event: threading.Event | None = None,
    ) -> bool:
        if not isinstance(wav_bytes, (bytes, bytearray)) or not wav_bytes:
            raise VoiceProcessingError("WAV playback payload must be non-empty bytes.")
        validated_id = validate_linux_device_id(device_id)
        aplay = self._resolve_bin("aplay")
        paplay = self._resolve_bin("paplay")

        if aplay:
            argv = [aplay, "-q", "-t", "wav"]
            if validated_id is not None:
                argv.append(f"--device={validated_id}")
            argv.append("-")
        elif paplay:
            argv = [paplay]
            if validated_id is not None:
                argv.append(f"--device={validated_id}")
        else:
            raise VoiceDeviceError("Neither 'aplay' nor 'paplay' is installed; text-only mode active.")

        with self._playback_lock:
            self._stop_playback_event.clear()

        proc = subprocess.Popen(
            argv,
            shell=False,
            env=build_safe_subprocess_env(),
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            start_new_session=(os.name != "nt"),
        )
        with self._playback_lock:
            self._active_play_proc = proc

        try:
            assert proc.stdin is not None
            try:
                proc.stdin.write(bytes(wav_bytes))
                proc.stdin.close()
            except BrokenPipeError:
                pass

            while proc.poll() is None:
                if self._stop_playback_event.is_set() or (cancel_event is not None and cancel_event.is_set()):
                    proc.terminate()
                    try:
                        proc.wait(timeout=1.0)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                    return False
                time.sleep(0.01)

            return proc.returncode == 0
        finally:
            with self._playback_lock:
                self._active_play_proc = None
            if proc.poll() is None:
                try:
                    proc.kill()
                except OSError:
                    pass
            if proc.stderr is not None:
                try:
                    proc.stderr.close()
                except OSError:
                    pass

    def stop_playback(self) -> None:
        self._stop_playback_event.set()
        with self._playback_lock:
            proc = self._active_play_proc
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
            except OSError:
                pass
