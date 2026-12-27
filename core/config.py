"""Runtime defaults; optional values are overridden by environment variables."""

import math
import os


CLOUD_MODEL = "gemini-3.5-flash-lite"
LOCAL_MODEL = "llama3"
CLOUD_EMBED_MODEL = "gemini-embedding-001"
LOCAL_EMBED_MODEL = "nomic-embed-text"
LOCAL_EMBED_URL = "http://127.0.0.1:11434/api/embed"
GEMINI_TIMEOUT_MS = 30_000
OLLAMA_TIMEOUT_SECONDS = 90
OLLAMA_EMBED_TIMEOUT_SECONDS = 30.0
COMMAND_TIMEOUT_SECONDS = 120
AGENT_MAX_STEPS = 8
PROJECT_MAX_FILES = 50
PROJECT_MAX_FILE_BYTES = 128 * 1024
PROJECT_MAX_TOTAL_BYTES = 2 * 1024 * 1024
LARGE_FILE_BYTES = 50 * 1024 * 1024
DISK_SCAN_MAX_FILES = 50_000
DISK_SCAN_MAX_DEPTH = 20
DISK_SCAN_TIMEOUT_SECONDS = 15.0

VOICE_ENABLED = False
VOICE_INTERACTION_MODE = "push_to_talk"
VOICE_SAMPLE_RATE_HZ = 16_000
VOICE_CHANNELS = 1
VOICE_MAX_PTT_SECONDS = 60.0
VOICE_SILENCE_TIMEOUT_SECONDS = 1.5
VOICE_MAX_CONTINUOUS_SECONDS = 120.0
VOICE_MAX_SESSION_SECONDS = 1_800.0
VOICE_MAX_AUDIO_BUFFER_BYTES = 20 * 1024 * 1024
VOICE_REQUIRE_TRANSCRIPTION_CONFIRMATION = True
VOICE_STORE_AUDIO = False
VOICE_STORE_TRANSCRIPTIONS = False
VOICE_ALLOW_CLOUD_AUDIO = False
VOICE_ALLOW_CLOUD_TEXT = False
VOICE_DEFAULT_LANGUAGE = "auto"
VOICE_MIN_CONFIDENCE = 0.55
VOICE_MAX_TTS_CHARS = 2_000
VOICE_MAX_TTS_QUEUE = 10
VOICE_STT_MODE = "auto"  # "auto" | "cloud" | "local"
VOICE_LOCAL_STT_MODEL_NAME = "small"
VOICE_LOCAL_STT_MODEL_PATH = r"C:\AI-Models\faster-whisper\small"
VOICE_LOCAL_STT_BEAM_SIZE = 5
VOICE_LOCAL_STT_VAD_FILTER = True
VOICE_LOCAL_STT_VAD_MIN_SILENCE_MS = 500
VOICE_LOCAL_STT_VAD_SPEECH_PAD_MS = 250
VOICE_LOCAL_STT_TEMPERATURE = 0.0
VOICE_LOCAL_STT_CONDITION_ON_PREVIOUS_TEXT = False
VOICE_LOCAL_STT_INITIAL_PROMPT = ""
VOICE_LOCAL_STT_TRIM_SILENCE = True
VOICE_LOCAL_STT_NORMALIZE_PEAK = True
VOICE_LOCAL_STT_NOISE_FLOOR_PEAK = 0.015
VOICE_LOCAL_STT_TARGET_PEAK = 0.75
VOICE_LOCAL_STT_MAX_GAIN = 6.0
VOICE_CLOUD_STT_ENABLED = True
VOICE_CLOUD_PRIVACY_ACKNOWLEDGED = False


IGNORE_DIRS = [
    ".agents",
    ".aws",
    ".codex",
    ".git",
    ".idea",
    ".pytest_cache",
    ".secrets",
    ".ssh",
    ".venv",
    ".vscode",
    "build",
    "dist",
    "node_modules",
    "venv",
    "__pycache__",
]

JUNK_DIRS = ["__pycache__", ".pytest_cache", "build", "dist"]


def get_cloud_model() -> str:
    return os.getenv("GEMINI_MODEL", CLOUD_MODEL).strip() or CLOUD_MODEL


def get_local_model() -> str:
    return os.getenv("OLLAMA_MODEL", LOCAL_MODEL).strip() or LOCAL_MODEL


def get_cloud_embed_model() -> str:
    return os.getenv("GEMINI_EMBED_MODEL", CLOUD_EMBED_MODEL).strip() or CLOUD_EMBED_MODEL


def get_local_embed_model() -> str:
    return os.getenv("OLLAMA_EMBED_MODEL", LOCAL_EMBED_MODEL).strip() or LOCAL_EMBED_MODEL


def get_voice_local_model_path() -> str:
    return (
        os.getenv("NEUROSHELL_VOICE_LOCAL_MODEL_PATH", VOICE_LOCAL_STT_MODEL_PATH).strip()
        or VOICE_LOCAL_STT_MODEL_PATH
    )


def get_timeout_seconds(name: str, default: float) -> float:
    try:
        value = float(os.getenv(name, str(default)))
    except ValueError:
        return float(default)
    if not math.isfinite(value):
        return float(default)
    return min(max(value, 1.0), 600.0)
