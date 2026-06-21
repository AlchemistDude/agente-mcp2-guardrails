import uuid
from typing import Optional

from sqlalchemy.orm import Session

from src.services.agent_service import AgentService
from src.services.guardrails import GuardrailAction, check_input, check_output
from src.utils.logger import get_logger

logger = get_logger(__name__)


async def handle_chat(
    question: str,
    user: str,
    session_id: Optional[str],
    db: Session,
) -> dict:
    # ── Input guardrail ──────────────────────────────────────────────────────
    input_check = check_input(question)
    if input_check.action == GuardrailAction.BLOCKED:
        logger.warning(
            "Input guardrail activado",
            extra={
                "user": user,
                "rule": input_check.rule_triggered,
                "question_preview": question[:120],
            },
        )
        return {
            "user": user,
            "answer": input_check.safe_response,
            "session_id": session_id or str(uuid.uuid4()),
            "trace_id": str(uuid.uuid4()),
            "guardrail_triggered": True,
            "guardrail_rule": input_check.rule_triggered,
        }

    # ── Llamada al agente ────────────────────────────────────────────────────
    service = AgentService(db)
    result = await service.chat(question=question, user=user, session_id=session_id)

    # ── Output guardrail ─────────────────────────────────────────────────────
    output_check = check_output(result["answer"])
    if output_check.action == GuardrailAction.BLOCKED:
        logger.warning(
            "Output guardrail activado",
            extra={
                "user": user,
                "rule": output_check.rule_triggered,
                "session_id": result.get("session_id"),
                "trace_id": result.get("trace_id"),
            },
        )
        return {
            **result,
            "answer": output_check.safe_response,
            "guardrail_triggered": True,
            "guardrail_rule": output_check.rule_triggered,
        }

    return {
        **result,
        "guardrail_triggered": False,
        "guardrail_rule": None,
    }
