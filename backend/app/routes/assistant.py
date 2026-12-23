"""Cyber AI Assistant chatbot routes."""
from __future__ import annotations

from fastapi import APIRouter, Depends

from ..models import User
from ..schemas import ChatRequest, ChatResponse
from ..security import get_current_user
from ..services.chatbot_service import SUGGESTED_TOPICS, get_assistant_reply

router = APIRouter(prefix="/api/assistant", tags=["Cyber AI Assistant"])


@router.get("/topics")
def get_topics():
    return {"topics": SUGGESTED_TOPICS}


@router.post("/chat", response_model=ChatResponse)
def chat(
    payload: ChatRequest,
    current_user: User = Depends(get_current_user),
):
    history = [{"role": m.role, "content": m.content} for m in payload.history]
    result = get_assistant_reply(payload.message.strip(), history)
    return ChatResponse(**result)
