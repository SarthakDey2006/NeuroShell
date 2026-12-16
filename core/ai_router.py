"""Compatibility wrapper around the single, maintained AI router."""

from core.ai_engine import hybrid_ai_router
from core.intent_detector import detect_intent


def route_query(query: str) -> str:
    return hybrid_ai_router(query, detect_intent(query))
