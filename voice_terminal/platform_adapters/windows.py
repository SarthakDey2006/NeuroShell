"""Pure-stdlib Windows winmm.dll audio adapter (zero third-party dependencies)."""

from __future__ import annotations

import ctypes
import io
import queue
import sys
import threading
import time
import wave
from typing import Any

from voice_terminal.models import (
    AudioDeviceInfo,
    AudioDeviceKind,
    VoiceCaptureError,
    VoiceDeviceError,
    VoiceProcessingError,
)


WAVE_MAPPER = 0xFFFFFFFF
WAVE_FORMAT_PCM = 1
MMSYSERR_NOERROR = 0
WHDR_DONE = 0x00000001
WHDR_PREPARED = 0x00000002
CALLBACK_NULL = 0x00000000
MAXPNAMELEN = 32


class WAVEINCAPSW(ctypes.Structure):
    _fields_ = [
        ("wMid", ctypes.c_uint16),
        ("wPid", ctypes.c_uint16),
        ("vDriverVersion", ctypes.c_uint32),
        ("szPname", ctypes.c_wchar * MAXPNAMELEN),
        ("dwFormats", ctypes.c_uint32),
        ("wChannels", ctypes.c_uint16),
        ("wReserved1", ctypes.c_uint16),
    ]


class WAVEOUTCAPSW(ctypes.Structure):
    _fields_ = [
        ("wMid", ctypes.c_uint16),
        ("wPid", ctypes.c_uint16),
        ("vDriverVersion", ctypes.c_uint32),
        ("szPname", ctypes.c_wchar * MAXPNAMELEN),
        ("dwFormats", ctypes.c_uint32),
        ("wChannels", ctypes.c_uint16),
        ("wReserved1", ctypes.c_uint16),
        ("dwSupport", ctypes.c_uint32),
    ]


class WAVEFORMATEX(ctypes.Structure):
    _fields_ = [
        ("wFormatTag", ctypes.c_uint16),
        ("nChannels", ctypes.c_uint16),
        ("nSamplesPerSec", ctypes.c_uint32),
        ("nAvgBytesPerSec", ctypes.c_uint32),
        ("nBlockAlign", ctypes.c_uint16),
        ("wBitsPerSample", ctypes.c_uint16),
        ("cbSize", ctypes.c_uint16),
    ]


class WAVEHDR(ctypes.Structure):
    _fields_ = [
        ("lpData", ctypes.c_void_p),
        ("dwBufferLength", ctypes.c_uint32),
        ("dwBytesRecorded", ctypes.c_uint32),
        ("dwUser", ctypes.c_size_t),
        ("dwFlags", ctypes.c_uint32),
        ("dwLoops", ctypes.c_uint32),
        ("lpNext", ctypes.c_void_p),
        ("reserved", ctypes.c_size_t),
    ]


def _configure_real_winmm(dll: Any) -> Any:
    win_dll_type = getattr(ctypes, "WinDLL", None)
    if win_dll_type is None or not isinstance(dll, win_dll_type):
        return dll

    dll.waveInGetNumDevs.argtypes = []
    dll.waveInGetNumDevs.restype = ctypes.c_uint32
    dll.waveInGetDevCapsW.argtypes = [ctypes.c_size_t, ctypes.c_void_p, ctypes.c_uint32]
    dll.waveInGetDevCapsW.restype = ctypes.c_uint32

    dll.waveOutGetNumDevs.argtypes = []
    dll.waveOutGetNumDevs.restype = ctypes.c_uint32
    dll.waveOutGetDevCapsW.argtypes = [ctypes.c_size_t, ctypes.c_void_p, ctypes.c_uint32]
    dll.waveOutGetDevCapsW.restype = ctypes.c_uint32

    dll.waveInOpen.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.c_size_t,
        ctypes.c_uint32,
    ]
    dll.waveInOpen.restype = ctypes.c_uint32
    dll.waveInPrepareHeader.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32]
    dll.waveInPrepareHeader.restype = ctypes.c_uint32
    dll.waveInAddBuffer.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32]
    dll.waveInAddBuffer.restype = ctypes.c_uint32
    dll.waveInStart.argtypes = [ctypes.c_void_p]
    dll.waveInStart.restype = ctypes.c_uint32
    dll.waveInStop.argtypes = [ctypes.c_void_p]
    dll.waveInStop.restype = ctypes.c_uint32
    dll.waveInReset.argtypes = [ctypes.c_void_p]
    dll.waveInReset.restype = ctypes.c_uint32
    dll.waveInUnprepareHeader.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32]
    dll.waveInUnprepareHeader.restype = ctypes.c_uint32
    dll.waveInClose.argtypes = [ctypes.c_void_p]
    dll.waveInClose.restype = ctypes.c_uint32

    dll.waveOutOpen.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.c_size_t,
        ctypes.c_uint32,
    ]
    dll.waveOutOpen.restype = ctypes.c_uint32
    dll.waveOutPrepareHeader.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32]
    dll.waveOutPrepareHeader.restype = ctypes.c_uint32
    dll.waveOutWrite.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32]
    dll.waveOutWrite.restype = ctypes.c_uint32
    dll.waveOutReset.argtypes = [ctypes.c_void_p]
    dll.waveOutReset.restype = ctypes.c_uint32
    dll.waveOutUnprepareHeader.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32]
    dll.waveOutUnprepareHeader.restype = ctypes.c_uint32
    dll.waveOutClose.argtypes = [ctypes.c_void_p]
    dll.waveOutClose.restype = ctypes.c_uint32
    return dll


def _load_default_winmm() -> Any:
    if sys.platform != "win32" or not hasattr(ctypes, "windll"):
        raise VoiceDeviceError("Windows winmm.dll is only available on Windows.")
    return _configure_real_winmm(ctypes.windll.winmm)


def _decode_supported_rates(dw_formats: int) -> tuple[int, ...]:
    rates: list[int] = [16_000]
    if dw_formats & 0x0000000F:
        rates.append(11_025)
    if dw_formats & 0x000000F0:
        rates.append(22_050)
    if dw_formats & 0x00000F00:
        rates.append(44_100)
    if dw_formats & 0x0000F000:
        rates.append(48_000)
    return tuple(dict.fromkeys(rates))


def _resolve_winmm_device_index(device_id: str | None, count: int) -> int:
    if device_id is None or device_id == "":
        return WAVE_MAPPER
    if not isinstance(device_id, str) or not device_id.strip().isdigit():
        raise VoiceDeviceError(f"Invalid Windows audio device ID '{device_id}'.")
    idx = int(device_id.strip())
    if idx < 0 or idx >= count:
        raise VoiceDeviceError(f"Windows audio device ID '{device_id}' is unavailable or disconnected.")
    return idx


class WindowsAudioInputStream:
    """Bounded multi-buffered waveIn capture stream."""

    def __init__(
        self,
        winmm: Any,
        *,
        device_index: int,
        sample_rate_hz: int,
        channels: int,
        chunk_frames: int,
        num_buffers: int = 4,
    ) -> None:
        self._winmm = winmm
        self._sample_rate_hz = sample_rate_hz
        self._channels = channels
        self._chunk_bytes = max(320, int(chunk_frames) * channels * 2)
        self._queue: queue.Queue[bytes] = queue.Queue(maxsize=128)
        self._stop_event = threading.Event()
        self._close_lock = threading.Lock()
        self._closed = False

        self._hwi = ctypes.c_void_p()
        self._buffers: list[Any] = []
        self._headers: list[WAVEHDR] = []
        self._header_ptrs: list[Any] = []

        wfx = WAVEFORMATEX()
        wfx.wFormatTag = WAVE_FORMAT_PCM
        wfx.nChannels = channels
        wfx.nSamplesPerSec = sample_rate_hz
        wfx.wBitsPerSample = 16
        wfx.nBlockAlign = channels * 2
        wfx.nAvgBytesPerSec = sample_rate_hz * wfx.nBlockAlign
        wfx.cbSize = 0

        rc = self._winmm.waveInOpen(
            ctypes.pointer(self._hwi),
            device_index,
            ctypes.pointer(wfx),
            0,
            0,
            CALLBACK_NULL,
        )
        if rc != MMSYSERR_NOERROR or not self._hwi.value:
            raise VoiceCaptureError(f"waveInOpen failed with winmm error code {rc}.")

        try:
            hdr_size = ctypes.sizeof(WAVEHDR)
            for _ in range(max(2, num_buffers)):
                raw_buf = ctypes.create_string_buffer(self._chunk_bytes)
                hdr = WAVEHDR()
                hdr.lpData = ctypes.cast(raw_buf, ctypes.c_void_p)
                hdr.dwBufferLength = self._chunk_bytes
                hdr.dwBytesRecorded = 0
                hdr.dwFlags = 0
                hdr_ptr = ctypes.pointer(hdr)

                rc_prep = self._winmm.waveInPrepareHeader(self._hwi, hdr_ptr, hdr_size)
                if rc_prep != MMSYSERR_NOERROR:
                    raise VoiceCaptureError(f"waveInPrepareHeader failed with code {rc_prep}.")
                rc_add = self._winmm.waveInAddBuffer(self._hwi, hdr_ptr, hdr_size)
                if rc_add != MMSYSERR_NOERROR:
                    raise VoiceCaptureError(f"waveInAddBuffer failed with code {rc_add}.")

                self._buffers.append(raw_buf)
                self._headers.append(hdr)
                self._header_ptrs.append(hdr_ptr)

            rc_start = self._winmm.waveInStart(self._hwi)
            if rc_start != MMSYSERR_NOERROR:
                raise VoiceCaptureError(f"waveInStart failed with code {rc_start}.")
        except Exception:
            self.close()
            raise

        self._reader_thread = threading.Thread(
            target=self._poll_loop,
            name="neuroshell-winmm-capture",
            daemon=True,
        )
        self._reader_thread.start()

    @property
    def is_open(self) -> bool:
        return not self._closed

    def _poll_loop(self) -> None:
        hdr_size = ctypes.sizeof(WAVEHDR)
        while not self._stop_event.is_set():
            progressed = False
            for raw_buf, hdr, hdr_ptr in zip(self._buffers, self._headers, self._header_ptrs):
                if self._stop_event.is_set():
                    break
                if hdr.dwFlags & WHDR_DONE:
                    progressed = True
                    recorded = min(int(hdr.dwBytesRecorded), self._chunk_bytes)
                    if recorded > 0:
                        chunk = bytes(raw_buf.raw[:recorded])
                        try:
                            self._queue.put(chunk, timeout=0.05)
                        except queue.Full:
                            pass
                    hdr.dwBytesRecorded = 0
                    hdr.dwFlags &= ~WHDR_DONE
                    if not self._stop_event.is_set() and self._hwi.value:
                        self._winmm.waveInAddBuffer(self._hwi, hdr_ptr, hdr_size)
            if not progressed:
                self._stop_event.wait(0.005)

    def read_chunk(self, timeout_seconds: float) -> bytes:
        if self._closed and self._queue.empty():
            return b""
        try:
            return self._queue.get(timeout=max(0.01, float(timeout_seconds)))
        except queue.Empty:
            return b""

    def close(self) -> None:
        with self._close_lock:
            if self._closed:
                return
            self._closed = True
            self._stop_event.set()

        thread = getattr(self, "_reader_thread", None)
        if thread is not None and thread.is_alive() and threading.current_thread() is not thread:
            thread.join(timeout=1.0)

        hwi = self._hwi
        if hwi and hwi.value:
            hdr_size = ctypes.sizeof(WAVEHDR)
            try:
                self._winmm.waveInStop(hwi)
            except Exception:
                pass
            try:
                self._winmm.waveInReset(hwi)
            except Exception:
                pass
            for hdr_ptr in self._header_ptrs:
                try:
                    self._winmm.waveInUnprepareHeader(hwi, hdr_ptr, hdr_size)
                except Exception:
                    pass
            try:
                self._winmm.waveInClose(hwi)
            except Exception:
                pass
            self._hwi = ctypes.c_void_p()


class WindowsAudioAdapter:
    """Windows audio adapter using passive winmm device discovery, capture, and playback."""

    def __init__(self, winmm: Any | None = None) -> None:
        self._winmm_override = winmm
        self._playback_lock = threading.Lock()
        self._stop_playback_event = threading.Event()
        self._active_wave_out: ctypes.c_void_p | None = None

    @property
    def platform_name(self) -> str:
        return "windows-winmm"

    def _get_winmm(self) -> Any:
        if self._winmm_override is not None:
            return _configure_real_winmm(self._winmm_override)
        return _load_default_winmm()

    def list_input_devices(self) -> list[AudioDeviceInfo]:
        try:
            winmm = self._get_winmm()
            count = int(winmm.waveInGetNumDevs())
        except VoiceDeviceError:
            return []
        except Exception as exc:
            raise VoiceDeviceError(f"Failed to query Windows input devices: {exc}") from exc

        devices: list[AudioDeviceInfo] = []
        caps_size = ctypes.sizeof(WAVEINCAPSW)
        for idx in range(max(0, count)):
            caps = WAVEINCAPSW()
            rc = winmm.waveInGetDevCapsW(idx, ctypes.pointer(caps), caps_size)
            if rc != MMSYSERR_NOERROR:
                continue
            devices.append(
                AudioDeviceInfo(
                    device_id=str(idx),
                    name=caps.szPname or f"Windows Microphone {idx}",
                    kind=AudioDeviceKind.INPUT,
                    is_default=(idx == 0),
                    supported_sample_rates=_decode_supported_rates(int(caps.dwFormats)),
                    max_channels=max(1, min(2, int(caps.wChannels or 1))),
                    backend=self.platform_name,
                    available=True,
                )
            )
        return devices

    def list_output_devices(self) -> list[AudioDeviceInfo]:
        try:
            winmm = self._get_winmm()
            count = int(winmm.waveOutGetNumDevs())
        except VoiceDeviceError:
            return []
        except Exception as exc:
            raise VoiceDeviceError(f"Failed to query Windows output devices: {exc}") from exc

        devices: list[AudioDeviceInfo] = []
        caps_size = ctypes.sizeof(WAVEOUTCAPSW)
        for idx in range(max(0, count)):
            caps = WAVEOUTCAPSW()
            rc = winmm.waveOutGetDevCapsW(idx, ctypes.pointer(caps), caps_size)
            if rc != MMSYSERR_NOERROR:
                continue
            devices.append(
                AudioDeviceInfo(
                    device_id=str(idx),
                    name=caps.szPname or f"Windows Speaker {idx}",
                    kind=AudioDeviceKind.OUTPUT,
                    is_default=(idx == 0),
                    supported_sample_rates=_decode_supported_rates(int(caps.dwFormats)),
                    max_channels=max(1, min(2, int(caps.wChannels or 2))),
                    backend=self.platform_name,
                    available=True,
                )
            )
        return devices

    def open_input_stream(
        self,
        device_id: str | None,
        *,
        sample_rate_hz: int = 16_000,
        channels: int = 1,
        chunk_frames: int = 1_600,
    ) -> WindowsAudioInputStream:
        winmm = self._get_winmm()
        count = int(winmm.waveInGetNumDevs())
        if count <= 0:
            raise VoiceDeviceError("No Windows microphone input device detected.")
        dev_idx = _resolve_winmm_device_index(device_id, count)
        return WindowsAudioInputStream(
            winmm,
            device_index=dev_idx,
            sample_rate_hz=sample_rate_hz,
            channels=channels,
            chunk_frames=chunk_frames,
        )

    def play_wav_bytes(
        self,
        wav_bytes: bytes,
        *,
        device_id: str | None = None,
        cancel_event: threading.Event | None = None,
    ) -> bool:
        if not isinstance(wav_bytes, (bytes, bytearray)) or not wav_bytes:
            raise VoiceProcessingError("WAV playback payload must be non-empty bytes.")
        try:
            with wave.open(io.BytesIO(bytes(wav_bytes)), "rb") as wf:
                channels = wf.getnchannels()
                sampwidth = wf.getsampwidth()
                framerate = wf.getframerate()
                nframes = wf.getnframes()
                pcm_data = wf.readframes(nframes)
        except wave.Error as exc:
            raise VoiceProcessingError(f"Invalid WAV payload for playback: {exc}") from exc

        if channels not in (1, 2) or sampwidth not in (1, 2) or framerate <= 0:
            raise VoiceProcessingError("Unsupported WAV format for Windows playback.")
        if not pcm_data:
            return True

        winmm = self._get_winmm()
        count = int(winmm.waveOutGetNumDevs())
        if count <= 0:
            raise VoiceDeviceError("No Windows audio output device detected.")
        dev_idx = _resolve_winmm_device_index(device_id, count)

        with self._playback_lock:
            self._stop_playback_event.clear()

        wfx = WAVEFORMATEX()
        wfx.wFormatTag = WAVE_FORMAT_PCM
        wfx.nChannels = channels
        wfx.nSamplesPerSec = framerate
        wfx.wBitsPerSample = sampwidth * 8
        wfx.nBlockAlign = channels * sampwidth
        wfx.nAvgBytesPerSec = framerate * wfx.nBlockAlign
        wfx.cbSize = 0

        hwo = ctypes.c_void_p()
        rc_open = winmm.waveOutOpen(
            ctypes.pointer(hwo),
            dev_idx,
            ctypes.pointer(wfx),
            0,
            0,
            CALLBACK_NULL,
        )
        if rc_open != MMSYSERR_NOERROR or not hwo.value:
            raise VoiceDeviceError(f"waveOutOpen failed with winmm error code {rc_open}.")

        pinned_buf = ctypes.create_string_buffer(pcm_data, len(pcm_data))
        hdr = WAVEHDR()
        hdr.lpData = ctypes.cast(pinned_buf, ctypes.c_void_p)
        hdr.dwBufferLength = len(pcm_data)
        hdr.dwFlags = 0
        hdr.dwLoops = 0
        hdr_ptr = ctypes.pointer(hdr)
        hdr_size = ctypes.sizeof(WAVEHDR)
        prepared = False

        try:
            with self._playback_lock:
                self._active_wave_out = hwo

            rc_prep = winmm.waveOutPrepareHeader(hwo, hdr_ptr, hdr_size)
            if rc_prep != MMSYSERR_NOERROR:
                raise VoiceDeviceError(f"waveOutPrepareHeader failed with code {rc_prep}.")
            prepared = True

            rc_write = winmm.waveOutWrite(hwo, hdr_ptr, hdr_size)
            if rc_write != MMSYSERR_NOERROR:
                raise VoiceDeviceError(f"waveOutWrite failed with code {rc_write}.")

            expected_seconds = len(pcm_data) / max(1, wfx.nAvgBytesPerSec)
            deadline = time.monotonic() + max(5.0, expected_seconds + 5.0)
            while True:
                if self._stop_playback_event.is_set() or (cancel_event is not None and cancel_event.is_set()):
                    return False
                if hdr.dwFlags & WHDR_DONE:
                    return True
                if time.monotonic() >= deadline:
                    return False
                time.sleep(0.01)
        finally:
            with self._playback_lock:
                self._active_wave_out = None
            try:
                winmm.waveOutReset(hwo)
            except Exception:
                pass
            if prepared:
                try:
                    winmm.waveOutUnprepareHeader(hwo, hdr_ptr, hdr_size)
                except Exception:
                    pass
            try:
                winmm.waveOutClose(hwo)
            except Exception:
                pass

    def stop_playback(self) -> None:
        self._stop_playback_event.set()
        with self._playback_lock:
            hwo = self._active_wave_out
        if hwo and hwo.value:
            try:
                winmm = self._get_winmm()
                winmm.waveOutReset(hwo)
            except Exception:
                pass
