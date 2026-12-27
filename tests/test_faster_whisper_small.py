"""Regression and unit tests for Faster-Whisper Small upgrade and accuracy tuning."""

from __future__ import annotations

import logging
import math
import struct
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from core import config as core_config
from voice_terminal.audio_processing import AudioProcessor
from voice_terminal.config import VoiceConfig, VoiceConfigStore
from voice_terminal.models import (
    AudioBuffer,
    ProviderInfo,
    ProviderKind,
    STTMode,
    TranscriptionResult,
    VoiceConfigurationError,
)
from voice_terminal.providers.faster_whisper_stt import FasterWhisperSTTProvider
from voice_terminal.voice_controller import VoiceController


def _make_sine_pcm16(amplitude: int, freq_hz: float = 440.0, duration_s: float = 0.5, rate: int = 16_000) -> bytes:
    n = int(rate * duration_s)
    samples = [
        max(-32_768, min(32_767, int(amplitude * math.sin(2.0 * math.pi * freq_hz * i / rate))))
        for i in range(n)
    ]
    return struct.pack(f"<{n}h", *samples)


def _make_silence_pcm16(duration_s: float = 0.5, rate: int = 16_000) -> bytes:
    return b"\x00\x00" * int(rate * duration_s)


def _populate_fake_model_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    (path / "config.json").write_text('{"alignment_heads": []}', encoding="utf-8")
    (path / "model.bin").write_bytes(b"SMALL_WEIGHTS" * 16)
    (path / "tokenizer.json").write_text("{}", encoding="utf-8")
    (path / "vocabulary.txt").write_text("hello\n", encoding="utf-8")


class FasterWhisperSmallTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="ns-fw-small-")
        self.root = Path(self._tmp.name)
        self.model_dir = self.root / "small"
        _populate_fake_model_dir(self.model_dir)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _fake_modules(
        self,
        *,
        transcribe_impl=None,
        recorded_calls: list[dict] | None = None,
        init_calls: list[dict] | None = None,
    ) -> dict:
        class _FakeWhisperModel:
            def __init__(self, path, **kwargs):
                if init_calls is not None:
                    init_calls.append({"path": path, **kwargs})

            def transcribe(self, audio_stream, **kwargs):
                if recorded_calls is not None:
                    recorded_calls.append({"stream": audio_stream, **kwargs})
                if transcribe_impl is not None:
                    return transcribe_impl(audio_stream, **kwargs)
                return [SimpleNamespace(text="hello small world")], SimpleNamespace(language="en")

        fake_ct2 = SimpleNamespace(get_supported_compute_types=lambda _dev: {"int8", "float32"})
        fake_fw = SimpleNamespace(WhisperModel=_FakeWhisperModel)
        return {"ctranslate2": fake_ct2, "faster_whisper": fake_fw}

    def test_defaults_point_to_small_and_tuned_settings(self) -> None:
        self.assertEqual(core_config.VOICE_LOCAL_STT_MODEL_NAME, "small")
        self.assertTrue(core_config.VOICE_LOCAL_STT_MODEL_PATH.endswith(r"faster-whisper\small"))
        cfg = VoiceConfig.from_core_defaults()
        self.assertEqual(cfg.language, "auto")
        self.assertEqual(cfg.stt_beam_size, 5)
        self.assertTrue(cfg.stt_vad_filter)
        self.assertEqual(cfg.stt_temperature, 0.0)
        self.assertFalse(cfg.stt_condition_on_previous_text)
        self.assertEqual(cfg.stt_initial_prompt, "")
        self.assertFalse(cfg.store_audio)

    def test_config_validation_rejects_bad_decoding_and_secret_prompt(self) -> None:
        for bad in (0, 11, -1, True):
            with self.assertRaises(VoiceConfigurationError):
                VoiceConfig.from_dotted_dict({"stt_beam_size": bad})
        for bad_t in (-0.1, 1.5, float("nan"), float("inf"), True):
            with self.assertRaises(VoiceConfigurationError):
                VoiceConfig.from_dotted_dict({"stt_temperature": bad_t})
        with self.assertRaises(VoiceConfigurationError):
            VoiceConfig.from_dotted_dict({"stt_initial_prompt": "AIza" + "SyD-ExampleFakeKey1234567890abcdef1"})
        with self.assertRaises(VoiceConfigurationError):
            VoiceConfig.from_dotted_dict({"language": "invalid language!"})
        with self.assertRaises(VoiceConfigurationError):
            VoiceConfig.from_dotted_dict({"store_audio": True})

        env_cfg = VoiceConfigStore(
            env={
                "NEUROSHELL_VOICE_BEAM_SIZE": "6",
                "NEUROSHELL_VOICE_VAD_FILTER": "false",
                "NEUROSHELL_VOICE_TEMPERATURE": "0.2",
                "NEUROSHELL_VOICE_CONDITION_ON_PREVIOUS_TEXT": "true",
                "NEUROSHELL_VOICE_INITIAL_PROMPT": "NeuroShell, Git, Python",
                "NEUROSHELL_VOICE_STORE_AUDIO": "true",
            }
        ).load()
        self.assertEqual(env_cfg.stt_beam_size, 6)
        self.assertFalse(env_cfg.stt_vad_filter)
        self.assertEqual(env_cfg.stt_temperature, 0.2)
        self.assertTrue(env_cfg.stt_condition_on_previous_text)
        self.assertEqual(env_cfg.stt_initial_prompt, "NeuroShell, Git, Python")
        self.assertFalse(env_cfg.store_audio)

    def test_diagnostics_report_small_and_tuning_without_base_key(self) -> None:
        init_calls: list[dict] = []
        modules = self._fake_modules(init_calls=init_calls)
        prov = FasterWhisperSTTProvider(
            model_path=self.model_dir,
            find_spec_fn=lambda name: object() if name in modules else None,
            import_module_fn=lambda name: modules[name],
        )
        diag = prov.diagnostics()
        self.assertEqual(diag["model_name"], "small")
        self.assertEqual(diag["device"], "cpu")
        self.assertEqual(diag["quantization"], "int8")
        self.assertTrue(diag["model_available"])
        self.assertNotIn("base_model_available", diag)
        self.assertFalse(diag["initialized"])
        self.assertEqual(diag["beam_size"], 5)
        self.assertTrue(diag["vad_filter"])
        self.assertEqual(diag["vad_parameters"], {"min_silence_duration_ms": 500, "speech_pad_ms": 250})
        self.assertEqual(diag["temperature"], 0.0)
        self.assertFalse(diag["condition_on_previous_text"])
        self.assertFalse(diag["initial_prompt_configured"])
        self.assertGreater(diag["model_storage_bytes"], 0)
        self.assertEqual(len(init_calls), 0)  # Lazy loading preserved

        info = prov.provider_info()
        self.assertEqual(info.model_name, "small")
        self.assertIn("small", info.display_name.casefold())

    def test_transcribe_passes_tuned_kwargs_without_multilingual_arg(self) -> None:
        calls: list[dict] = []
        init_calls: list[dict] = []
        modules = self._fake_modules(recorded_calls=calls, init_calls=init_calls)
        prov = FasterWhisperSTTProvider(
            model_path=self.model_dir,
            find_spec_fn=lambda name: object() if name in modules else None,
            import_module_fn=lambda name: modules[name],
        )
        buf = AudioBuffer(pcm_bytes=_make_sine_pcm16(8_000, duration_s=0.4))

        res_auto = prov.transcribe(buf, language="auto")
        self.assertTrue(res_auto.ok)
        self.assertEqual(res_auto.cleaned_text, "hello small world")
        self.assertEqual(len(init_calls), 1)
        kw = calls[0]
        self.assertIsNone(kw["language"])
        self.assertEqual(kw["task"], "transcribe")
        self.assertEqual(kw["beam_size"], 5)
        self.assertEqual(kw["temperature"], 0.0)
        self.assertFalse(kw["condition_on_previous_text"])
        self.assertTrue(kw["vad_filter"])
        self.assertEqual(kw["vad_parameters"], {"min_silence_duration_ms": 500, "speech_pad_ms": 250})
        self.assertNotIn("initial_prompt", kw)
        self.assertNotIn("multilingual", kw)

        # Updating decoding settings reuses the single loaded model instance
        prov.update_transcription_settings(initial_prompt="NeuroShell Git", beam_size=4)
        res_bn = prov.transcribe(buf, language="bn")
        self.assertTrue(res_bn.ok)
        self.assertEqual(len(init_calls), 1)
        kw2 = calls[1]
        self.assertEqual(kw2["language"], "bn")
        self.assertEqual(kw2["beam_size"], 4)
        self.assertEqual(kw2["initial_prompt"], "NeuroShell Git")
        self.assertNotIn("multilingual", kw2)

    def test_vad_failure_falls_back_once_without_vad(self) -> None:
        calls: list[dict] = []

        def _fail_on_vad(_stream, **kwargs):
            if kwargs.get("vad_filter"):
                raise RuntimeError("Silero VAD ONNX error")
            return [SimpleNamespace(text="recovered without vad")], SimpleNamespace(language="hi")

        modules = self._fake_modules(transcribe_impl=_fail_on_vad, recorded_calls=calls)
        prov = FasterWhisperSTTProvider(
            model_path=self.model_dir,
            find_spec_fn=lambda name: object() if name in modules else None,
            import_module_fn=lambda name: modules[name],
        )
        buf = AudioBuffer(pcm_bytes=_make_sine_pcm16(8_000, duration_s=0.4))
        with self.assertLogs("voice_terminal.providers.faster_whisper_stt", level=logging.WARNING):
            res = prov.transcribe(buf, language="hi")

        self.assertTrue(res.ok)
        self.assertEqual(res.cleaned_text, "recovered without vad")
        self.assertEqual(res.detected_language, "hi")
        self.assertEqual(len(calls), 2)
        self.assertTrue(calls[0]["vad_filter"])
        self.assertFalse(calls[1]["vad_filter"])
        self.assertNotIn("vad_parameters", calls[1])

    def test_audio_preprocessing_local_only_and_cloud_untouched(self) -> None:
        proc = AudioProcessor()

        # 1. Pure silence below noise floor is never amplified
        silent = _make_silence_pcm16(0.3)
        norm_silent, gain_s = proc.normalize_peak_pcm16(silent)
        self.assertEqual(gain_s, 1.0)
        self.assertEqual(norm_silent, silent)

        near_noise = _make_sine_pcm16(200, duration_s=0.3)  # peak ~0.006 < 0.015
        norm_noise, gain_n = proc.normalize_peak_pcm16(near_noise)
        self.assertEqual(gain_n, 1.0)
        self.assertEqual(norm_noise, near_noise)

        # 2. Quiet speech is boosted, capped by max_gain, never clips
        quiet = _make_sine_pcm16(2_000, duration_s=0.3)  # peak ~0.061
        norm_quiet, gain_q = proc.normalize_peak_pcm16(quiet, target_peak=0.75, max_gain=6.0)
        self.assertEqual(gain_q, 6.0)
        self.assertAlmostEqual(proc.compute_peak(norm_quiet), (2_000 * 6) / 32_768.0, places=3)

        # 3. Loud audio is left unchanged (no attenuation)
        loud = _make_sine_pcm16(28_000, duration_s=0.3)
        norm_loud, gain_l = proc.normalize_peak_pcm16(loud)
        self.assertEqual(gain_l, 1.0)
        self.assertEqual(norm_loud, loud)

        # 4. Default process_buffer() leaves silence trimming and normalization OFF (Cloud STT invariant)
        padded_buf = AudioBuffer(
            pcm_bytes=_make_silence_pcm16(0.5) + _make_sine_pcm16(2_000, duration_s=0.3) + _make_silence_pcm16(0.5)
        )
        default_out = proc.process_buffer(padded_buf)
        self.assertFalse(default_out.silence_trimmed)
        self.assertEqual(default_out.pcm_bytes, padded_buf.pcm_bytes)

        # 5. Local preprocessing trims outer silence with generous padding and boosts quiet speech
        local_out = proc.process_buffer(
            padded_buf,
            trim_silence=True,
            trim_pad_frames=10,
            normalize_peak=True,
        )
        self.assertTrue(local_out.silence_trimmed)
        self.assertLess(len(local_out.pcm_bytes), len(padded_buf.pcm_bytes))
        self.assertGreater(local_out.duration_seconds, 0.5)  # 0.3s tone + 0.2s lead + 0.2s trail
        self.assertGreater(local_out.peak_level, default_out.peak_level)

    def test_local_mode_never_calls_gemini_and_propagates_config(self) -> None:
        cloud_calls = 0

        class _BoomCloudSTT:
            def is_available(self) -> bool:
                return True

            def provider_info(self) -> ProviderInfo:
                return ProviderInfo(
                    provider_id="cloud:gemini_stt",
                    display_name="Gemini Cloud",
                    kind=ProviderKind.CLOUD,
                    available=True,
                    model_name="gemini-3.5-flash-lite",
                )

            def transcribe(self, *_args, **_kwargs) -> TranscriptionResult:
                nonlocal cloud_calls
                cloud_calls += 1
                raise AssertionError("Gemini Cloud STT must never be called in LOCAL mode")

        recorded: list[dict] = []
        init_calls: list[dict] = []
        modules = self._fake_modules(recorded_calls=recorded, init_calls=init_calls)
        fw_prov = FasterWhisperSTTProvider(
            model_path=self.model_dir,
            find_spec_fn=lambda name: object() if name in modules else None,
            import_module_fn=lambda name: modules[name],
        )
        cfg = VoiceConfig.from_core_defaults()
        cfg.stt_mode = STTMode.LOCAL.value
        cfg.enabled = True
        ctrl = VoiceController(
            config=cfg,
            cloud_stt=_BoomCloudSTT(),
            faster_whisper_stt=fw_prov,
        )
        ctrl.update_config("stt_beam_size", 3, initiated_by_user=True)
        ctrl.update_config("language", "bn", initiated_by_user=True)

        sel = ctrl.get_next_provider(probe_network=False)
        self.assertFalse(sel.is_cloud)
        self.assertEqual(sel.provider_id, "local:faster_whisper")

        # Direct local transcribe uses updated settings and never touches Gemini
        buf = AudioBuffer(pcm_bytes=_make_sine_pcm16(4_000, duration_s=0.3))
        tr = ctrl.recognizer.transcribe_with_mode(buf, mode=STTMode.LOCAL, language="bn")
        self.assertTrue(tr.ok)
        self.assertFalse(tr.is_cloud)
        self.assertEqual(cloud_calls, 0)
        self.assertEqual(recorded[0]["beam_size"], 3)
        self.assertEqual(recorded[0]["language"], "bn")
        self.assertEqual(len(init_calls), 1)

    def test_rejects_credential_path_and_invalid_prompt_in_provider(self) -> None:
        with self.assertRaises(ValueError):
            FasterWhisperSTTProvider(model_path=self.model_dir, beam_size=99)
        with self.assertRaises(ValueError):
            FasterWhisperSTTProvider(model_path=self.model_dir, temperature=2.0)
        with self.assertRaises(ValueError):
            FasterWhisperSTTProvider(
                model_path=self.model_dir,
                initial_prompt="sk-1234567890abcdefghijklmnop",
            )


if __name__ == "__main__":
    unittest.main()
