"""Explicit-activation, bounded microphone capture with immediate cancellation."""

from __future__ import annotations

import math
import threading
import time
from typing import Callable

from voice_terminal.audio_devices import AudioDeviceManager
from voice_terminal.audio_processing import AudioProcessor
from voice_terminal.models import (
    AudioBuffer,
    VoiceCancelledError,
    VoiceCaptureError,
    VoiceDeviceError,
    VoiceLimits,
)
from voice_terminal.platform_adapters.base import AudioInputStream


class AudioCapturer:
    """Captures bounded PCM audio only upon explicit PTT or continuous activation."""

    def __init__(
        self,
        device_manager: AudioDeviceManager,
        processor: AudioProcessor,
        limits: VoiceLimits,
    ) -> None:
        self._device_manager = device_manager
        self._processor = processor
        self._limits = limits
        self._lock = threading.RLock()
        self._shutdown_event = threading.Event()
        self._shutdown_seq = 0
        self._active_stream: AudioInputStream | None = None
        self._capturing = False

    @property
    def is_capturing(self) -> bool:
        with self._lock:
            return self._capturing

    def update_limits(self, limits: VoiceLimits) -> None:
        """Update capture limits (called when VoiceConfig changes or resets)."""
        with self._lock:
            self._limits = limits

    def _begin_capture(
        self,
        device_id: str | None,
        *,
        cancel_event: threading.Event | None = None,
    ) -> tuple[str, AudioInputStream, VoiceLimits]:
        if cancel_event is not None and cancel_event.is_set():
            raise VoiceCancelledError("Audio capture cancelled before stream open.")

        with self._lock:
            if self._capturing:
                raise VoiceCaptureError("Audio capture is already active.")
            self._shutdown_event.clear()
            start_seq = self._shutdown_seq
            limits = self._limits

        if cancel_event is not None and cancel_event.is_set():
            raise VoiceCancelledError("Audio capture cancelled before stream open.")

        resolved_dev, _notice = self._device_manager.resolve_active_input_device(device_id or "")
        if resolved_dev is None:
            raise VoiceDeviceError("No microphone input device available; text-only mode active.")

        if self._shutdown_event.is_set() or (cancel_event is not None and cancel_event.is_set()):
            raise VoiceCancelledError("Audio capture cancelled before stream open.")

        chunk_frames = max(320, limits.sample_rate_hz // 10)  # 100 ms chunks
        stream = self._device_manager.adapter.open_input_stream(
            resolved_dev.device_id,
            sample_rate_hz=limits.sample_rate_hz,
            channels=limits.channels,
            chunk_frames=chunk_frames,
        )
        with self._lock:
            if (
                self._shutdown_seq != start_seq
                or self._shutdown_event.is_set()
                or (cancel_event is not None and cancel_event.is_set())
            ):
                try:
                    stream.close()
                except Exception:
                    pass
                raise VoiceCancelledError("Audio capture cancelled before stream open.")
            self._active_stream = stream
            self._capturing = True
        return resolved_dev.device_id, stream, limits

    def _end_capture(self, stream: AudioInputStream | None) -> None:
        if stream is not None:
            try:
                stream.close()
            except Exception:
                pass
        with self._lock:
            if self._active_stream is stream:
                self._active_stream = None
            self._capturing = False

    def _is_cancelled(self, cancel_event: threading.Event | None) -> bool:
        return self._shutdown_event.is_set() or (cancel_event is not None and cancel_event.is_set())

    def capture_push_to_talk(
        self,
        *,
        device_id: str | None = None,
        release_event: threading.Event,
        cancel_event: threading.Event | None = None,
        max_seconds: float | None = None,
    ) -> AudioBuffer:
        """Capture audio while push-to-talk is held until release, cancel, or limit."""
        if cancel_event is not None and cancel_event.is_set():
            raise VoiceCancelledError("Audio capture cancelled before stream open.")

        with self._lock:
            limits = self._limits

        effective_max = (
            min(float(max_seconds), float(limits.max_ptt_seconds))
            if max_seconds is not None
            else float(limits.max_ptt_seconds)
        )
        if effective_max <= 0.0:
            raise VoiceCaptureError("max_seconds must be positive.")

        resolved_id, stream, limits = self._begin_capture(device_id, cancel_event=cancel_event)
        frame_bytes = limits.channels * limits.sample_width_bytes
        max_bytes = limits.max_audio_buffer_bytes
        chunks: list[bytes] = []
        total_bytes = 0
        truncated = False
        truncation_reason = ""
        start = time.monotonic()

        try:
            while True:
                if self._is_cancelled(cancel_event):
                    raise VoiceCancelledError("Push-to-talk capture cancelled.")
                if release_event.is_set():
                    break
                if (time.monotonic() - start) >= effective_max:
                    truncated = True
                    truncation_reason = f"Reached max push-to-talk duration ({effective_max:.1f}s)."
                    break

                chunk = stream.read_chunk(0.05)
                if self._is_cancelled(cancel_event):
                    raise VoiceCancelledError("Push-to-talk capture cancelled.")
                if not chunk:
                    if release_event.is_set():
                        break
                    continue

                aligned_len = (len(chunk) // frame_bytes) * frame_bytes
                if aligned_len <= 0:
                    continue
                if aligned_len < len(chunk):
                    chunk = chunk[:aligned_len]

                remaining = max_bytes - total_bytes
                if remaining <= 0:
                    truncated = True
                    truncation_reason = f"Reached max audio buffer limit ({max_bytes} bytes)."
                    break
                if len(chunk) > remaining:
                    fit = (remaining // frame_bytes) * frame_bytes
                    if fit > 0:
                        chunks.append(chunk[:fit])
                        total_bytes += fit
                    truncated = True
                    truncation_reason = f"Reached max audio buffer limit ({max_bytes} bytes)."
                    break

                chunks.append(chunk)
                total_bytes += len(chunk)
        finally:
            self._end_capture(stream)

        pcm = b"".join(chunks)
        bytes_per_sec = limits.sample_rate_hz * frame_bytes
        duration = len(pcm) / bytes_per_sec if bytes_per_sec > 0 else 0.0
        return AudioBuffer(
            pcm_bytes=pcm,
            sample_rate_hz=limits.sample_rate_hz,
            channels=limits.channels,
            sample_width_bytes=limits.sample_width_bytes,
            duration_seconds=duration,
            device_id=resolved_id,
            truncated=truncated,
            truncation_reason=truncation_reason,
        )

    def capture_continuous_utterance(
        self,
        *,
        device_id: str | None = None,
        stop_event: threading.Event,
        cancel_event: threading.Event | None = None,
        silence_timeout: float | None = None,
        max_seconds: float | None = None,
        speech_threshold: float = 0.015,
        no_speech_timeout: float | None = None,
        progress_cb: Callable[[float, float], None] | None = None,
    ) -> AudioBuffer:
        """Capture one bounded continuous-mode utterance using energy VAD + silence timeout."""
        if cancel_event is not None and cancel_event.is_set():
            raise VoiceCancelledError("Audio capture cancelled before stream open.")

        with self._lock:
            limits = self._limits

        effective_max = (
            min(float(max_seconds), float(limits.max_continuous_seconds))
            if max_seconds is not None
            else float(limits.max_continuous_seconds)
        )
        effective_silence = (
            float(silence_timeout)
            if silence_timeout is not None
            else float(limits.silence_timeout_seconds)
        )
        if effective_max <= 0.0 or effective_silence <= 0.0:
            raise VoiceCaptureError("Continuous capture duration and silence timeout must be positive.")

        effective_no_speech: float | None = None
        if no_speech_timeout is not None:
            effective_no_speech = float(no_speech_timeout)
            if not math.isfinite(effective_no_speech) or effective_no_speech <= 0.0:
                raise VoiceCaptureError("no_speech_timeout must be finite and positive.")

        resolved_id, stream, limits = self._begin_capture(device_id, cancel_event=cancel_event)
        frame_bytes = limits.channels * limits.sample_width_bytes
        max_bytes = limits.max_audio_buffer_bytes
        chunks: list[bytes] = []
        total_bytes = 0
        truncated = False
        truncation_reason = ""
        start = time.monotonic()
        speech_started = False
        last_speech_time = start

        def _emit_progress(elapsed_s: float, rms_val: float) -> None:
            if progress_cb is not None:
                try:
                    progress_cb(max(0.0, elapsed_s), max(0.0, min(1.0, rms_val)))
                except Exception:
                    pass

        try:
            while True:
                if self._is_cancelled(cancel_event):
                    raise VoiceCancelledError("Continuous capture cancelled.")
                if stop_event.is_set():
                    break
                now = time.monotonic()
                if (now - start) >= effective_max:
                    truncated = True
                    truncation_reason = f"Reached max continuous recording duration ({effective_max:.1f}s)."
                    break
                if speech_started and (now - last_speech_time) >= effective_silence:
                    break
                if not speech_started and effective_no_speech is not None and (now - start) >= effective_no_speech:
                    break

                chunk = stream.read_chunk(0.05)
                if self._is_cancelled(cancel_event):
                    raise VoiceCancelledError("Continuous capture cancelled.")
                if not chunk:
                    if stop_event.is_set():
                        break
                    now = time.monotonic()
                    _emit_progress(now - start, 0.0)
                    if speech_started and (now - last_speech_time) >= effective_silence:
                        break
                    if not speech_started and effective_no_speech is not None and (now - start) >= effective_no_speech:
                        break
                    continue

                aligned_len = (len(chunk) // frame_bytes) * frame_bytes
                if aligned_len <= 0:
                    continue
                if aligned_len < len(chunk):
                    chunk = chunk[:aligned_len]

                if progress_cb is not None:
                    rms = self._processor.compute_rms_normalized(chunk)
                    _emit_progress(time.monotonic() - start, rms)

                if self._processor.is_speech_chunk(chunk, rms_threshold=speech_threshold):
                    speech_started = True
                    last_speech_time = time.monotonic()

                remaining = max_bytes - total_bytes
                if remaining <= 0:
                    truncated = True
                    truncation_reason = f"Reached max audio buffer limit ({max_bytes} bytes)."
                    break
                if len(chunk) > remaining:
                    fit = (remaining // frame_bytes) * frame_bytes
                    if fit > 0:
                        chunks.append(chunk[:fit])
                        total_bytes += fit
                    truncated = True
                    truncation_reason = f"Reached max audio buffer limit ({max_bytes} bytes)."
                    break

                chunks.append(chunk)
                total_bytes += len(chunk)

                if speech_started and (time.monotonic() - last_speech_time) >= effective_silence:
                    break
        finally:
            self._end_capture(stream)

        pcm = b"".join(chunks)
        bytes_per_sec = limits.sample_rate_hz * frame_bytes
        duration = len(pcm) / bytes_per_sec if bytes_per_sec > 0 else 0.0
        return AudioBuffer(
            pcm_bytes=pcm,
            sample_rate_hz=limits.sample_rate_hz,
            channels=limits.channels,
            sample_width_bytes=limits.sample_width_bytes,
            duration_seconds=duration,
            device_id=resolved_id,
            truncated=truncated,
            truncation_reason=truncation_reason,
        )

    def shutdown(self) -> None:
        """Stop any active capture immediately and leave zero background threads/streams."""
        with self._lock:
            self._shutdown_seq += 1
            self._shutdown_event.set()
            stream = self._active_stream
            self._active_stream = None
            self._capturing = False
        if stream is not None:
            try:
                stream.close()
            except Exception:
                pass
