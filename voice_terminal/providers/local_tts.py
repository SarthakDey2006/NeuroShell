"""Local-first Text-to-Speech provider (no shell invocation, no auto-install)."""

from __future__ import annotations

import importlib
import importlib.util
import inspect
import os
import shutil
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Callable

from agent.project_analyzer import redact_secrets
from core.process_runner import (
    build_safe_subprocess_env,
    resolve_safe_executable,
)
from core.security_validator import is_credential_path
from voice_terminal.models import (
    ProviderInfo,
    ProviderKind,
    SpeechRequest,
    SpeechResult,
    VoiceDeviceError,
    sanitize_voice_text,
)
from voice_terminal.platform_adapters.base import AudioPlatformAdapter


_FORBIDDEN_SHELL_NAMES = frozenset(
    {"powershell", "powershell.exe", "pwsh", "pwsh.exe", "cmd", "cmd.exe", "bash", "sh", "zsh"}
)


def _is_forbidden_executable(name: str) -> bool:
    leaf = Path(name.replace("\\", "/")).name.casefold()
    return leaf in _FORBIDDEN_SHELL_NAMES


class LocalTTSProvider:
    """Local TTS supporting injected callables, pyttsx3, or validated piper/espeak-ng/espeak."""

    def __init__(
        self,
        *,
        speak_fn: Callable[..., Any] | None = None,
        platform_adapter: AudioPlatformAdapter | None = None,
        piper_model_path: str | os.PathLike[str] | None = None,
        cli_executable: str | None = None,
        which_fn: Callable[..., str | None] = shutil.which,
        find_spec_fn: Callable[[str], Any] = importlib.util.find_spec,
        output_device_id: str | None = None,
    ) -> None:
        if cli_executable and _is_forbidden_executable(cli_executable):
            raise ValueError(f"Shell/interpreter executable '{cli_executable}' is strictly forbidden for TTS.")
        self._speak_fn = speak_fn
        self._adapter = platform_adapter
        self._piper_model_path = Path(piper_model_path) if piper_model_path else None
        self._cli_executable = cli_executable
        self._which_fn = which_fn
        self._find_spec_fn = find_spec_fn
        self._output_device_id = output_device_id
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._active_proc: subprocess.Popen[bytes] | None = None
        self._active_pyttsx3: Any | None = None

    def _validated_piper_model(self) -> Path | None:
        if self._piper_model_path is None or is_credential_path(self._piper_model_path):
            return None
        try:
            resolved = self._piper_model_path.resolve(strict=True)
        except OSError:
            return None
        return resolved if resolved.is_file() else None

    def _resolve_cli(self, name: str) -> str | None:
        if _is_forbidden_executable(name):
            return None
        resolved = resolve_safe_executable(
            name,
            allow_explicit_path=bool(self._cli_executable and name == self._cli_executable),
            which_fn=self._which_fn,
        )
        if resolved and _is_forbidden_executable(resolved):
            return None
        return resolved

    def _detect_backend(self) -> tuple[str, str]:
        if self._speak_fn is not None:
            return "injected_local_tts", ""

        if self._cli_executable:
            resolved = self._resolve_cli(self._cli_executable)
            if resolved:
                leaf = Path(resolved).stem.casefold()
                if leaf == "piper":
                    if self._validated_piper_model() is not None:
                        return f"piper:{resolved}", ""
                    return "", "Piper executable found, but no valid local piper model path was configured."
                if leaf in {"espeak-ng", "espeak"}:
                    return f"espeak:{resolved}", ""
                return "", f"Unsupported local TTS executable '{leaf}'; expected piper, espeak-ng, or espeak."

        try:
            if self._find_spec_fn("pyttsx3") is not None:
                return "pyttsx3", ""
        except Exception:
            pass

        piper_bin = self._resolve_cli("piper")
        if piper_bin and self._validated_piper_model() is not None:
            return f"piper:{piper_bin}", ""

        for espeak_name in ("espeak-ng", "espeak"):
            espeak_bin = self._resolve_cli(espeak_name)
            if espeak_bin:
                return f"espeak:{espeak_bin}", ""

        return (
            "",
            "No local TTS engine (pyttsx3, piper with local model, espeak-ng, or espeak) is installed.",
        )

    def supported_voices(self) -> tuple[str, ...]:
        return ("default",)

    def is_available(self) -> bool:
        backend, _ = self._detect_backend()
        return bool(backend)

    def provider_info(self) -> ProviderInfo:
        backend, reason = self._detect_backend()
        provider_id = f"local:{backend.split(':', 1)[0]}" if backend else "local:unavailable"
        return ProviderInfo(
            provider_id=provider_id,
            display_name="Local Text-to-Speech",
            kind=ProviderKind.LOCAL,
            available=bool(backend),
            model_name=self._piper_model_path.name if self._piper_model_path else "",
            languages=("auto", "en", "hi", "bn"),
            voices=self.supported_voices(),
            reason=reason or f"Active local TTS backend: {backend.split(':', 1)[0]}",
            privacy_note="Speech synthesis runs locally on this device.",
        )

    def _run_wav_subprocess(
        self,
        argv: list[str],
        *,
        input_bytes: bytes | None = None,
        timeout_seconds: float = 30.0,
        cancel_event: threading.Event | None = None,
    ) -> bytes:
        proc = subprocess.Popen(
            argv,
            shell=False,
            env=build_safe_subprocess_env(),
            stdin=subprocess.PIPE if input_bytes is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=(os.name != "nt"),
        )
        with self._lock:
            self._active_proc = proc

        try:
            deadline = time.monotonic() + timeout_seconds
            if input_bytes is not None and proc.stdin is not None:
                try:
                    proc.stdin.write(input_bytes)
                    proc.stdin.close()
                except OSError:
                    pass
            while proc.poll() is None:
                if self._stop_event.is_set() or (cancel_event is not None and cancel_event.is_set()):
                    proc.terminate()
                    try:
                        proc.wait(timeout=1.0)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                    raise InterruptedError("TTS synthesis stopped.")
                if time.monotonic() >= deadline:
                    proc.terminate()
                    try:
                        proc.wait(timeout=1.0)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                    raise TimeoutError("Local TTS synthesis timed out.")
                time.sleep(0.02)

            stdout = proc.stdout.read() if proc.stdout is not None else b""
            stderr = proc.stderr.read() if proc.stderr is not None else b""
            if proc.returncode != 0:
                err_text, _ = redact_secrets(stderr.decode("utf-8", errors="replace").strip())
                raise RuntimeError(f"Local TTS process failed ({proc.returncode}): {err_text}")
            return stdout
        finally:
            with self._lock:
                if self._active_proc is proc:
                    self._active_proc = None
            for pipe in (proc.stdout, proc.stderr):
                if pipe is not None:
                    try:
                        pipe.close()
                    except OSError:
                        pass

    def _speak_espeak(
        self,
        exe: str,
        request: SpeechRequest,
        cancel_event: threading.Event | None,
    ) -> None:
        wpm = max(80, min(350, int(round(175 * request.rate))))
        amp = max(0, min(200, int(round(100 * request.volume))))
        tmp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(suffix=".wav", delete=False) as handle:
                tmp_path = Path(handle.name)
            argv = [
                exe,
                "-s",
                str(wpm),
                "-a",
                str(amp),
                "-w",
                str(tmp_path),
                "--stdin",
            ]
            if request.voice and request.voice != "default":
                argv.extend(["-v", sanitize_voice_text(request.voice, max_chars=32)])
            self._run_wav_subprocess(
                argv,
                input_bytes=request.text.encode("utf-8"),
                cancel_event=cancel_event,
            )
            wav_bytes = tmp_path.read_bytes()
        finally:
            if tmp_path is not None:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass

        if self._adapter is None:
            raise VoiceDeviceError("No audio output adapter configured for WAV playback.")
        self._adapter.play_wav_bytes(
            wav_bytes,
            device_id=self._output_device_id,
            cancel_event=cancel_event,
        )

    def _speak_piper(
        self,
        exe: str,
        model_path: Path,
        request: SpeechRequest,
        cancel_event: threading.Event | None,
    ) -> None:
        tmp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(suffix=".wav", delete=False) as handle:
                tmp_path = Path(handle.name)
            length_scale = max(0.5, min(2.0, 1.0 / request.rate))
            argv = [
                exe,
                "--model",
                str(model_path),
                "--length_scale",
                f"{length_scale:.2f}",
                "--output_file",
                str(tmp_path),
            ]
            self._run_wav_subprocess(
                argv,
                input_bytes=request.text.encode("utf-8"),
                cancel_event=cancel_event,
            )
            wav_bytes = tmp_path.read_bytes()
        finally:
            if tmp_path is not None:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass

        if self._adapter is None:
            raise VoiceDeviceError("No audio output adapter configured for WAV playback.")
        self._adapter.play_wav_bytes(
            wav_bytes,
            device_id=self._output_device_id,
            cancel_event=cancel_event,
        )

    def _speak_pyttsx3(self, request: SpeechRequest) -> None:
        pyttsx3 = importlib.import_module("pyttsx3")
        engine = pyttsx3.init()
        with self._lock:
            self._active_pyttsx3 = engine
        try:
            base_rate = engine.getProperty("rate") or 175
            engine.setProperty("rate", int(round(float(base_rate) * request.rate)))
            engine.setProperty("volume", request.volume)
            engine.say(request.text)
            engine.runAndWait()
        finally:
            with self._lock:
                if self._active_pyttsx3 is engine:
                    self._active_pyttsx3 = None

    def _invoke_injected(
        self,
        request: SpeechRequest,
        cancel_event: threading.Event | None,
    ) -> Any:
        assert self._speak_fn is not None
        sig = inspect.signature(self._speak_fn)
        params = sig.parameters
        accepts_kwargs = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
        kwargs: dict[str, Any] = {}
        if accepts_kwargs or "cancel_event" in params:
            kwargs["cancel_event"] = cancel_event
        return self._speak_fn(request, **kwargs)

    def speak(
        self,
        request: SpeechRequest,
        *,
        cancel_event: threading.Event | None = None,
    ) -> SpeechResult:
        self._stop_event.clear()
        start = time.monotonic()

        if cancel_event is not None and cancel_event.is_set():
            return SpeechResult(
                ok=False,
                provider_id="local:tts",
                is_cloud=False,
                spoken_chars=0,
                interrupted=True,
                duration_ms=0.0,
                error="Speech cancelled before start.",
            )

        backend, reason = self._detect_backend()
        if not backend:
            return SpeechResult(
                ok=False,
                provider_id="local:unavailable",
                is_cloud=False,
                spoken_chars=0,
                interrupted=False,
                duration_ms=(time.monotonic() - start) * 1000.0,
                error=reason,
            )

        provider_id = f"local:{backend.split(':', 1)[0]}"
        try:
            if self._speak_fn is not None:
                res = self._invoke_injected(request, cancel_event)
                elapsed_ms = (time.monotonic() - start) * 1000.0
                if isinstance(res, SpeechResult):
                    return SpeechResult(
                        ok=res.ok,
                        provider_id=res.provider_id or provider_id,
                        is_cloud=False,
                        spoken_chars=res.spoken_chars,
                        interrupted=res.interrupted,
                        duration_ms=res.duration_ms or elapsed_ms,
                        error=res.error,
                    )
                if res is False:
                    return SpeechResult(
                        ok=False,
                        provider_id=provider_id,
                        is_cloud=False,
                        spoken_chars=0,
                        interrupted=self._stop_event.is_set()
                        or (cancel_event is not None and cancel_event.is_set()),
                        duration_ms=elapsed_ms,
                        error="Local TTS playback stopped or failed.",
                    )
                return SpeechResult(
                    ok=True,
                    provider_id=provider_id,
                    is_cloud=False,
                    spoken_chars=len(request.text),
                    interrupted=False,
                    duration_ms=elapsed_ms,
                )

            if backend == "pyttsx3":
                self._speak_pyttsx3(request)
            elif backend.startswith("piper:"):
                model = self._validated_piper_model()
                assert model is not None
                self._speak_piper(backend[6:], model, request, cancel_event)
            elif backend.startswith("espeak:"):
                self._speak_espeak(backend[7:], request, cancel_event)
            else:
                raise RuntimeError(f"Unsupported local TTS backend '{backend}'.")

            elapsed_ms = (time.monotonic() - start) * 1000.0
            if self._stop_event.is_set() or (cancel_event is not None and cancel_event.is_set()):
                return SpeechResult(
                    ok=False,
                    provider_id=provider_id,
                    is_cloud=False,
                    spoken_chars=0,
                    interrupted=True,
                    duration_ms=elapsed_ms,
                    error="Speech playback interrupted.",
                )
            return SpeechResult(
                ok=True,
                provider_id=provider_id,
                is_cloud=False,
                spoken_chars=len(request.text),
                interrupted=False,
                duration_ms=elapsed_ms,
            )
        except InterruptedError:
            return SpeechResult(
                ok=False,
                provider_id=provider_id,
                is_cloud=False,
                spoken_chars=0,
                interrupted=True,
                duration_ms=(time.monotonic() - start) * 1000.0,
                error="Speech playback interrupted.",
            )
        except Exception as exc:
            safe_err, _ = redact_secrets(str(exc))
            return SpeechResult(
                ok=False,
                provider_id=provider_id,
                is_cloud=False,
                spoken_chars=0,
                interrupted=self._stop_event.is_set()
                or (cancel_event is not None and cancel_event.is_set()),
                duration_ms=(time.monotonic() - start) * 1000.0,
                error=f"Local TTS error: {safe_err}",
            )

    def stop(self) -> None:
        self._stop_event.set()
        with self._lock:
            proc = self._active_proc
            engine = self._active_pyttsx3
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=1.0)
            except (OSError, subprocess.TimeoutExpired):
                try:
                    proc.kill()
                except OSError:
                    pass
        if engine is not None:
            try:
                engine.stop()
            except Exception:
                pass
        if self._adapter is not None:
            try:
                self._adapter.stop_playback()
            except Exception:
                pass
