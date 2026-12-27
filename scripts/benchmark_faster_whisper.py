"""Local-only benchmark utility for NeuroShell Faster-Whisper Small STT.

Never uploads audio or calls cloud APIs. Measures:
- Model initialization latency
- Per-file transcription latency and detected language
- Word Error Rate (WER) and Character Error Rate (CER) when reference text is supplied
- Optional process memory footprint (if supported on OS)

Usage examples:
    .\\.venv\\Scripts\\python.exe -B -X utf8 scripts/benchmark_faster_whisper.py --wav sample.wav
    .\\.venv\\Scripts\\python.exe -B -X utf8 scripts/benchmark_faster_whisper.py --manifest bench_manifest.json

Manifest JSON schema:
    [
        {"wav": "samples/en_1.wav", "reference": "open git status", "language": "auto"},
        {"wav": "samples/bn_1.wav", "reference": "আজকের আবহাওয়া কেমন", "language": "bn"}
    ]
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from core.config import get_voice_local_model_path
from voice_terminal.audio_processing import AudioProcessor
from voice_terminal.models import AudioBuffer
from voice_terminal.providers.faster_whisper_stt import FasterWhisperSTTProvider


def _levenshtein(seq_a: list[str], seq_b: list[str]) -> int:
    if not seq_a:
        return len(seq_b)
    if not seq_b:
        return len(seq_a)
    prev = list(range(len(seq_b) + 1))
    for i, item_a in enumerate(seq_a, start=1):
        curr = [i] + [0] * len(seq_b)
        for j, item_b in enumerate(seq_b, start=1):
            cost = 0 if item_a == item_b else 1
            curr[j] = min(
                prev[j] + 1,      # deletion
                curr[j - 1] + 1,  # insertion
                prev[j - 1] + cost,  # substitution
            )
        prev = curr
    return prev[-1]


def compute_wer(reference: str, hypothesis: str) -> float:
    ref_words = reference.casefold().split()
    hyp_words = hypothesis.casefold().split()
    if not ref_words:
        return 0.0 if not hyp_words else 1.0
    return _levenshtein(ref_words, hyp_words) / float(len(ref_words))


def compute_cer(reference: str, hypothesis: str) -> float:
    ref_chars = list(reference.casefold().strip())
    hyp_chars = list(hypothesis.casefold().strip())
    if not ref_chars:
        return 0.0 if not hyp_chars else 1.0
    return _levenshtein(ref_chars, hyp_chars) / float(len(ref_chars))


def _load_wav_buffer(path: Path, processor: AudioProcessor) -> AudioBuffer:
    raw = path.read_bytes()
    pcm, rate, channels, width = processor.wav_to_pcm(raw)
    mono = processor.convert_to_mono_16khz_pcm16(
        pcm,
        src_rate=rate,
        src_channels=channels,
        src_width=width,
    )
    return AudioBuffer(
        pcm_bytes=mono,
        sample_rate_hz=16_000,
        channels=1,
        sample_width_bytes=2,
        duration_seconds=(len(mono) / 32_000.0) if mono else 0.0,
        device_id=f"bench:{path.name}",
    )


def _get_rss_mb() -> float | None:
    if sys.platform == "win32":
        try:
            import ctypes
            from ctypes import wintypes

            class _PMC(ctypes.Structure):
                _fields_ = [
                    ("cb", wintypes.DWORD),
                    ("PageFaultCount", wintypes.DWORD),
                    ("PeakWorkingSetSize", ctypes.c_size_t),
                    ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                    ("PagefileUsage", ctypes.c_size_t),
                    ("PeakPagefileUsage", ctypes.c_size_t),
                ]

            pmc = _PMC()
            pmc.cb = ctypes.sizeof(_PMC)
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.GetCurrentProcess.restype = wintypes.HANDLE
            handle = kernel32.GetCurrentProcess()
            fn = getattr(kernel32, "K32GetProcessMemoryInfo", None)
            if fn is None:
                psapi = ctypes.WinDLL("psapi", use_last_error=True)
                fn = psapi.GetProcessMemoryInfo
            fn.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PMC), wintypes.DWORD]
            fn.restype = wintypes.BOOL
            if fn(handle, ctypes.byref(pmc), pmc.cb):
                return pmc.WorkingSetSize / (1024.0 * 1024.0)
        except Exception:
            return None
    else:
        try:
            import resource

            ru = resource.getrusage(resource.RUSAGE_SELF)
            return ru.ru_maxrss / 1024.0
        except Exception:
            return None
    return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Local-only Faster-Whisper Small STT benchmark (zero cloud calls)."
    )
    parser.add_argument("--model-path", default=get_voice_local_model_path())
    parser.add_argument("--wav", action="append", default=[], help="Path to a WAV file to benchmark.")
    parser.add_argument("--manifest", help="JSON manifest listing {wav, reference, language} entries.")
    parser.add_argument("--language", default="auto", help="Default language for --wav entries.")
    parser.add_argument("--beam-size", type=int, default=5)
    parser.add_argument("--no-vad", action="store_true", help="Disable Silero VAD filter.")
    parser.add_argument("--initial-prompt", default="", help="Optional technical vocabulary prompt.")
    parser.add_argument("--json-out", help="Optional path to write JSON benchmark report.")
    args = parser.parse_args(argv)

    entries: list[dict[str, Any]] = []
    if args.manifest:
        mpath = Path(args.manifest).expanduser().resolve()
        loaded = json.loads(mpath.read_text(encoding="utf-8"))
        if not isinstance(loaded, list):
            print("Manifest must be a JSON array.", file=sys.stderr)
            return 2
        base_dir = mpath.parent
        for item in loaded:
            if not isinstance(item, dict) or not item.get("wav"):
                continue
            wav_p = Path(str(item["wav"]))
            if not wav_p.is_absolute():
                wav_p = (base_dir / wav_p).resolve()
            entries.append(
                {
                    "wav": wav_p,
                    "reference": str(item.get("reference", "")),
                    "language": str(item.get("language", args.language)),
                }
            )

    for w in args.wav:
        entries.append(
            {
                "wav": Path(w).expanduser().resolve(),
                "reference": "",
                "language": args.language,
            }
        )

    if not entries:
        print("Provide at least one --wav or --manifest entry.", file=sys.stderr)
        return 2

    processor = AudioProcessor()
    provider = FasterWhisperSTTProvider(
        model_path=args.model_path,
        beam_size=args.beam_size,
        vad_filter=not args.no_vad,
        initial_prompt=args.initial_prompt,
        processor=processor,
    )
    diag = provider.diagnostics()
    if not diag["ready"]:
        print(f"Faster-Whisper Small not ready: {diag['reason']}", file=sys.stderr)
        return 1

    rss_before = _get_rss_mb()
    t0 = time.monotonic()
    provider.warm_up()
    init_ms = (time.monotonic() - t0) * 1000.0
    rss_after_init = _get_rss_mb()

    results: list[dict[str, Any]] = []
    for entry in entries:
        wav_path: Path = entry["wav"]
        if not wav_path.is_file():
            results.append({"wav": str(wav_path), "ok": False, "error": "File not found"})
            continue
        buf = _load_wav_buffer(wav_path, processor)
        tr = provider.transcribe(buf, language=entry["language"], timeout_seconds=120.0)
        ref = entry["reference"]
        row: dict[str, Any] = {
            "wav": str(wav_path),
            "audio_duration_s": round(buf.duration_seconds, 3),
            "requested_language": entry["language"],
            "detected_language": tr.detected_language,
            "ok": tr.ok,
            "transcript": tr.cleaned_text,
            "latency_ms": round(tr.processing_time_ms, 1),
            "rtf": round((tr.processing_time_ms / 1000.0) / buf.duration_seconds, 3)
            if buf.duration_seconds > 0
            else None,
            "error": tr.error,
        }
        if ref:
            row["reference"] = ref
            row["wer"] = round(compute_wer(ref, tr.cleaned_text), 4)
            row["cer"] = round(compute_cer(ref, tr.cleaned_text), 4)
        results.append(row)

    report = {
        "model_name": diag["model_name"],
        "model_path": diag["configured_model_path"],
        "device": diag["device"],
        "quantization": diag["quantization"],
        "beam_size": diag["beam_size"],
        "vad_filter": diag["vad_filter"],
        "initial_prompt_configured": diag["initial_prompt_configured"],
        "model_storage_bytes": diag["model_storage_bytes"],
        "model_init_ms": round(init_ms, 1),
        "rss_before_init_mb": round(rss_before, 1) if rss_before is not None else None,
        "rss_after_init_mb": round(rss_after_init, 1) if rss_after_init is not None else None,
        "rss_after_run_mb": round(r, 1) if (r := _get_rss_mb()) is not None else None,
        "cloud_calls": 0,
        "samples": results,
    }

    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")

    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
