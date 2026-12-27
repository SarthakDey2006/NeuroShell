"""Pure Python 3.13 stdlib PCM/WAV audio processing (no audioop dependency)."""

from __future__ import annotations

import array
import io
import math
import struct
import sys
import wave

from voice_terminal.models import (
    AudioBuffer,
    MAX_BUFFER_HARD_CAP,
    ProcessedAudio,
    VoiceProcessingError,
)


_WAV_READ_CHUNK_FRAMES = 16_384


class AudioProcessor:
    """Bounded, pure-stdlib PCM16/WAV conversion, metrics, and VAD helpers."""

    @staticmethod
    def pcm_to_wav(
        pcm_bytes: bytes,
        *,
        sample_rate_hz: int = 16_000,
        channels: int = 1,
        sample_width_bytes: int = 2,
    ) -> bytes:
        if not isinstance(pcm_bytes, (bytes, bytearray)):
            raise VoiceProcessingError("pcm_bytes must be bytes.")
        if len(pcm_bytes) > MAX_BUFFER_HARD_CAP:
            raise VoiceProcessingError(
                f"PCM payload exceeds maximum buffer limit ({MAX_BUFFER_HARD_CAP} bytes)."
            )
        if channels not in (1, 2) or sample_width_bytes not in (1, 2):
            raise VoiceProcessingError("Unsupported PCM channels or sample width.")
        if not (8_000 <= int(sample_rate_hz) <= 48_000):
            raise VoiceProcessingError("sample_rate_hz must be between 8000 and 48000.")
        frame_bytes = channels * sample_width_bytes
        if len(pcm_bytes) % frame_bytes != 0:
            raise VoiceProcessingError("PCM data is not aligned to sample frame size.")

        buf = io.BytesIO()
        with wave.open(buf, "wb") as wf:
            wf.setnchannels(channels)
            wf.setsampwidth(sample_width_bytes)
            wf.setframerate(sample_rate_hz)
            wf.writeframes(bytes(pcm_bytes))
        return buf.getvalue()

    @staticmethod
    def wav_to_pcm(
        wav_bytes: bytes,
        *,
        max_bytes: int = MAX_BUFFER_HARD_CAP,
    ) -> tuple[bytes, int, int, int]:
        """Decode WAV bytes safely in bounded chunks (guards against spoofed nframes OOM)."""
        if not isinstance(wav_bytes, (bytes, bytearray)):
            raise VoiceProcessingError("wav_bytes must be bytes.")
        if max_bytes <= 0 or max_bytes > MAX_BUFFER_HARD_CAP:
            raise VoiceProcessingError(f"max_bytes must be within 1..{MAX_BUFFER_HARD_CAP}.")
        if len(wav_bytes) > max_bytes + 4096:
            raise VoiceProcessingError(
                f"WAV payload ({len(wav_bytes)} bytes) exceeds maximum allowed size ({max_bytes + 4096} bytes)."
            )

        try:
            with wave.open(io.BytesIO(bytes(wav_bytes)), "rb") as wf:
                channels = wf.getnchannels()
                sample_width = wf.getsampwidth()
                sample_rate = wf.getframerate()
                comptype = wf.getcomptype()

                if comptype != "NONE":
                    raise VoiceProcessingError(f"Compressed WAV format '{comptype}' is not supported.")
                if channels not in (1, 2):
                    raise VoiceProcessingError(f"Unsupported WAV channel count: {channels}.")
                if sample_width not in (1, 2):
                    raise VoiceProcessingError(f"Unsupported WAV sample width: {sample_width} bytes.")
                if not (8_000 <= sample_rate <= 48_000):
                    raise VoiceProcessingError(f"Unsupported WAV sample rate: {sample_rate} Hz.")

                chunks: list[bytes] = []
                total_bytes = 0
                while True:
                    chunk = wf.readframes(_WAV_READ_CHUNK_FRAMES)
                    if not chunk:
                        break
                    total_bytes += len(chunk)
                    if total_bytes > max_bytes:
                        raise VoiceProcessingError(
                            f"Decoded WAV PCM exceeds maximum limit of {max_bytes} bytes."
                        )
                    chunks.append(chunk)
        except (wave.Error, EOFError, struct.error) as exc:
            raise VoiceProcessingError(f"Invalid WAV data: {exc}") from exc

        pcm = b"".join(chunks)
        frame_bytes = channels * sample_width
        if len(pcm) % frame_bytes != 0:
            raise VoiceProcessingError("Decoded WAV PCM data is not frame-aligned.")
        return pcm, sample_rate, channels, sample_width

    @staticmethod
    def convert_to_mono_16khz_pcm16(
        pcm_bytes: bytes,
        *,
        src_rate: int,
        src_channels: int,
        src_width: int = 2,
        max_output_bytes: int = MAX_BUFFER_HARD_CAP,
    ) -> bytes:
        """Convert 8-bit or 16-bit mono/stereo PCM to mono 16 kHz signed PCM16."""
        if not isinstance(pcm_bytes, (bytes, bytearray)):
            raise VoiceProcessingError("pcm_bytes must be bytes.")
        if max_output_bytes <= 0 or max_output_bytes > MAX_BUFFER_HARD_CAP:
            raise VoiceProcessingError(f"max_output_bytes must be within 1..{MAX_BUFFER_HARD_CAP}.")
        if src_width not in (1, 2):
            raise VoiceProcessingError(f"Unsupported PCM sample width {src_width}; expected 1 or 2.")
        if src_channels not in (1, 2):
            raise VoiceProcessingError(f"Unsupported channel count {src_channels}; expected 1 or 2.")
        if not (8_000 <= int(src_rate) <= 48_000):
            raise VoiceProcessingError(f"Unsupported source sample rate {src_rate} Hz.")

        raw = bytes(pcm_bytes)
        frame_bytes = src_channels * src_width
        if len(raw) % frame_bytes != 0:
            raise VoiceProcessingError("Source PCM buffer is not aligned to sample frame boundary.")
        if not raw:
            return b""

        # Convert source bytes into signed 16-bit samples in an array('h').
        if src_width == 1:
            # Unsigned 8-bit PCM centered at 128 -> signed 16-bit
            samples = array.array("h", ((b - 128) << 8 for b in raw))
        else:
            samples = array.array("h")
            samples.frombytes(raw)
            if sys.byteorder == "big":
                samples.byteswap()

        # Downmix multi-channel to mono.
        if src_channels == 2:
            mono = array.array(
                "h",
                ((samples[i] + samples[i + 1]) // 2 for i in range(0, len(samples), 2)),
            )
        else:
            mono = samples

        num_frames = len(mono)
        if num_frames == 0:
            return b""

        target_rate = 16_000
        if src_rate == target_rate:
            expected_bytes = num_frames * 2
            if expected_bytes > max_output_bytes:
                raise VoiceProcessingError(
                    f"Converted PCM ({expected_bytes} bytes) exceeds max_output_bytes ({max_output_bytes})."
                )
            out = array.array("h", mono)
        else:
            target_frames = max(1, int(round(num_frames * target_rate / src_rate)))
            expected_bytes = target_frames * 2
            if expected_bytes > max_output_bytes:
                raise VoiceProcessingError(
                    f"Resampled PCM ({expected_bytes} bytes) exceeds max_output_bytes ({max_output_bytes})."
                )
            out = array.array("h")
            if num_frames == 1:
                out.extend([mono[0]] * target_frames)
            else:
                ratio = (num_frames - 1) / max(1, target_frames - 1)
                for idx in range(target_frames):
                    pos = idx * ratio
                    left = int(pos)
                    right = min(left + 1, num_frames - 1)
                    frac = pos - left
                    val = int(round(mono[left] * (1.0 - frac) + mono[right] * frac))
                    if val > 32_767:
                        val = 32_767
                    elif val < -32_768:
                        val = -32_768
                    out.append(val)

        if sys.byteorder == "big":
            out.byteswap()
        out_bytes = out.tobytes()
        if len(out_bytes) > max_output_bytes:
            raise VoiceProcessingError(
                f"Output PCM ({len(out_bytes)} bytes) exceeds max_output_bytes ({max_output_bytes})."
            )
        return out_bytes

    @staticmethod
    def _pcm16_samples(pcm_bytes: bytes) -> array.array:
        if not pcm_bytes:
            return array.array("h")
        if len(pcm_bytes) % 2 != 0:
            raise VoiceProcessingError("PCM16 buffer length must be a multiple of 2 bytes.")
        samples = array.array("h")
        samples.frombytes(pcm_bytes)
        if sys.byteorder == "big":
            samples.byteswap()
        return samples

    @classmethod
    def compute_rms_normalized(cls, pcm_bytes: bytes) -> float:
        samples = cls._pcm16_samples(pcm_bytes)
        if not samples:
            return 0.0
        sum_sq = sum(s * s for s in samples)
        rms = math.sqrt(sum_sq / len(samples))
        return min(1.0, rms / 32_768.0)

    @classmethod
    def compute_rms_dbfs(cls, pcm_bytes: bytes) -> float:
        norm = cls.compute_rms_normalized(pcm_bytes)
        if norm <= 0.0:
            return -120.0
        db = 20.0 * math.log10(norm)
        return max(-120.0, min(0.0, db))

    @classmethod
    def compute_peak(cls, pcm_bytes: bytes) -> float:
        samples = cls._pcm16_samples(pcm_bytes)
        if not samples:
            return 0.0
        peak = max(abs(s) for s in samples)
        return min(1.0, peak / 32_768.0)

    @classmethod
    def is_speech_chunk(
        cls,
        pcm_bytes: bytes,
        *,
        rms_threshold: float = 0.015,
    ) -> bool:
        if not pcm_bytes:
            return False
        return cls.compute_rms_normalized(pcm_bytes) >= float(rms_threshold)

    @classmethod
    def normalize_peak_pcm16(
        cls,
        pcm_bytes: bytes,
        *,
        noise_floor_peak: float = 0.015,
        target_peak: float = 0.75,
        max_gain: float = 6.0,
    ) -> tuple[bytes, float]:
        """Bounded, noise-floor-gated peak normalization for quiet PCM16 speech.

        Returns (normalized_pcm_bytes, applied_gain). Audio below noise_floor_peak
        or already loud enough is returned unchanged with gain=1.0.
        """
        if not math.isfinite(noise_floor_peak) or not (0.0 < noise_floor_peak < 1.0):
            raise VoiceProcessingError("noise_floor_peak must be finite and within (0.0, 1.0).")
        if not math.isfinite(target_peak) or not (0.0 < target_peak <= 0.99):
            raise VoiceProcessingError("target_peak must be finite and within (0.0, 0.99].")
        if not math.isfinite(max_gain) or not (1.0 <= max_gain <= 20.0):
            raise VoiceProcessingError("max_gain must be finite and within [1.0, 20.0].")

        samples = cls._pcm16_samples(pcm_bytes)
        if not samples:
            return pcm_bytes, 1.0

        peak_abs = max(abs(s) for s in samples)
        peak_norm = peak_abs / 32_768.0
        if peak_norm < noise_floor_peak:
            return pcm_bytes, 1.0

        gain = min(float(max_gain), float(target_peak) / peak_norm)
        if gain <= 1.05:
            return pcm_bytes, 1.0

        out = array.array("h")
        for s in samples:
            scaled = int(round(s * gain))
            if scaled > 32_767:
                scaled = 32_767
            elif scaled < -32_768:
                scaled = -32_768
            out.append(scaled)
        if sys.byteorder == "big":
            out.byteswap()
        return out.tobytes(), gain

    def process_buffer(
        self,
        buf: AudioBuffer,
        *,
        trim_silence: bool = False,
        rms_threshold: float = 0.015,
        trim_pad_frames: int = 1,
        normalize_peak: bool = False,
        noise_floor_peak: float = 0.015,
        target_peak: float = 0.75,
        max_gain: float = 6.0,
    ) -> ProcessedAudio:
        pcm16 = self.convert_to_mono_16khz_pcm16(
            buf.pcm_bytes,
            src_rate=buf.sample_rate_hz,
            src_channels=buf.channels,
            src_width=buf.sample_width_bytes,
        )
        silence_trimmed = False
        if trim_silence and pcm16:
            # 20 ms frames at 16 kHz mono PCM16 = 640 bytes
            frame_bytes = 640
            pad = max(0, int(trim_pad_frames))
            chunks = [pcm16[i : i + frame_bytes] for i in range(0, len(pcm16), frame_bytes)]
            active_indices = [
                idx for idx, chunk in enumerate(chunks) if self.is_speech_chunk(chunk, rms_threshold=rms_threshold)
            ]
            if active_indices:
                first_idx = max(0, active_indices[0] - pad)
                last_idx = min(len(chunks) - 1, active_indices[-1] + pad)
                trimmed = b"".join(chunks[first_idx : last_idx + 1])
                if len(trimmed) < len(pcm16):
                    silence_trimmed = True
                pcm16 = trimmed

        if normalize_peak and pcm16:
            pcm16, _gain = self.normalize_peak_pcm16(
                pcm16,
                noise_floor_peak=noise_floor_peak,
                target_peak=target_peak,
                max_gain=max_gain,
            )

        rms_level = self.compute_rms_normalized(pcm16)
        peak_level = self.compute_peak(pcm16)
        speech_detected = self.is_speech_chunk(pcm16, rms_threshold=rms_threshold) or peak_level >= max(
            rms_threshold * 2.0, 0.03
        )
        duration_seconds = len(pcm16) / (16_000 * 2) if pcm16 else 0.0
        wav_bytes = self.pcm_to_wav(
            pcm16,
            sample_rate_hz=16_000,
            channels=1,
            sample_width_bytes=2,
        )
        return ProcessedAudio(
            wav_bytes=wav_bytes,
            pcm_bytes=pcm16,
            sample_rate_hz=16_000,
            channels=1,
            sample_width_bytes=2,
            duration_seconds=duration_seconds,
            rms_level=rms_level,
            peak_level=peak_level,
            speech_detected=speech_detected,
            silence_trimmed=silence_trimmed,
        )
