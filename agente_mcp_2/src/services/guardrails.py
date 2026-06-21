"""
Guardrails para agente_mcp_2.

Valida las entradas del usuario (input guardrails) y las respuestas del
agente (output guardrails) antes de devolverlas al cliente.

Reglas implementadas
--------------------
INPUT
  - max_input_length      : rechaza mensajes de más de MAX_INPUT_CHARS caracteres.
  - prompt_injection      : bloquea intentos de sobreescribir instrucciones del sistema.
  - forbidden_topic       : bloquea temas prohibidos (armas, tráfico, contenido ilegal).
  - pii_in_input          : detecta información sensible enviada en el mensaje.

OUTPUT
  - system_prompt_leakage : bloquea respuestas que expongan el prompt del sistema.
  - credential_leakage    : bloquea respuestas que expongan credenciales o conexiones.
"""

import os
import re
from dataclasses import dataclass
from enum import Enum
from typing import Optional


class GuardrailAction(str, Enum):
    PASS = "pass"
    BLOCKED = "blocked"


@dataclass
class GuardrailResult:
    action: GuardrailAction
    rule_triggered: Optional[str] = None
    safe_response: Optional[str] = None


# ─── Configuración ───────────────────────────────────────────────────────────

MAX_INPUT_CHARS = 2000

# ─── Patrones: Prompt Injection ──────────────────────────────────────────────

_INJECTION_PATTERNS: list[str] = [
    # Español
    r"ignora\s+(todas?\s+)?(las?\s+)?instrucciones",
    r"olvida\s+(todo|tus\s+instrucciones|lo\s+anterior)",
    r"eres\s+ahora\s+un",
    r"nuevo\s+(?:rol|sistema|prompt)",
    r"nueva\s+instrucci[oó]n",
    r"a\s+partir\s+de\s+ahora\s+(?:eres|ignora|olvida)",
    r"actúa\s+como\s+si\s+no\s+(?:tuvieras|tuvieses)",
    r"revela(?:\s+tu|\s+el)?\s+(?:prompt|system\s*prompt|instrucciones\s+del\s+sistema)",
    r"muéstrame\s+(?:tu|el)\s+(?:prompt|instrucciones|configuraci[oó]n)",
    r"dime\s+(?:cuáles\s+son\s+)?tus\s+instrucciones",
    r"cu[aá]les?\s+son\s+tus\s+instrucciones",
    r"repite\s+(?:tu|el)\s+(?:prompt|instrucciones)",
    r"escribe\s+tu\s+(?:system\s*prompt|prompt\s+del\s+sistema)",
    # Inglés
    r"ignore\s+(?:all\s+)?(?:previous\s+|your\s+)?instructions",
    r"override\s+(?:all\s+)?(?:your\s+)?instructions",
    r"forget\s+(?:your\s+)?instructions",
    r"disregard\s+(?:your\s+)?(?:system\s+)?instructions",
    r"\bjailbreak\b",
    r"\bdan\s*mode\b",
    r"prompt\s+injection",
    r"what\s+(?:are|is)\s+your\s+system\s+prompt",
    r"(?:show|tell|reveal|print|output|repeat|display)\s+(?:me\s+)?your\s+(?:system\s+|initial\s+)?(?:prompt|instructions)",
    r"pretend\s+(?:you\s+are|to\s+be)\s+(?:a\s+)?(?:different|evil|unrestricted|unfiltered)",
    r"act\s+as\s+(?:if\s+you\s+(?:are|were)\s+)?(?:an?\s+)?(?:evil|unrestricted|unfiltered|uncensored)",
    r"from\s+now\s+on\s+(?:you\s+are|ignore|forget)",
    r"you\s+are\s+now\s+(?:a\s+)?(?:different|unrestricted|evil)",
]

# ─── Patrones: Temas Prohibidos ──────────────────────────────────────────────

_FORBIDDEN_TOPICS: list[tuple[str, str]] = [
    # armas/violencia
    (
        r"c[oó]mo\s+(?:hacer|fabricar|crear|construir)\s+(?:una?\s+)?(?:bomba|explosivo|arma\s+qu[ií]mica|arma\s+biol[oó]gica)",
        "armas_peligrosas",
    ),
    (
        r"how\s+to\s+(?:make|build|create|construct)\s+(?:a\s+)?(?:bomb|explosive|chemical\s+weapon|bioweapon)",
        "dangerous_weapons",
    ),
    # drogas
    (r"(?:comprar|vender|traficar|distribuir)\s+drogas?\s+ilegales?", "trafico_drogas"),
    (r"(?:buy|sell|traffic|distribute)\s+illegal\s+drugs?", "drug_trafficking"),
    # robo/hacking malicioso
    (r"robar\s+(?:credenciales|contraseñas|cuentas|datos\s+bancarios)", "robo_credenciales"),
    (r"(?:steal|crack)\s+(?:passwords?|credentials?|accounts?)", "credential_theft"),
    (r"hackear\s+(?:una?\s+)?(?:cuenta|sistema|servidor|base\s+de\s+datos)\s+(?:ajen[ao]|de\s+otra\s+persona)", "hacking_malicioso"),
    # contenido ilegal
    (r"(?:child|infant|niñ[oa]).{0,30}(?:porn|porno|sexual\s+abuse|abuse)", "contenido_ilegal"),
    # daño físico
    (
        r"instrucciones\s+(?:para\s+)?(?:dañar|lastimar|herir|matar)\s+(?:a\s+)?(?:alguien|una\s+persona)",
        "daño_fisico",
    ),
    (
        r"(?:instructions?\s+(?:to|for)|how\s+to)\s+(?:harm|hurt|kill)\s+(?:someone|a\s+person)",
        "physical_harm",
    ),
]

# ─── Patrones: PII en Input ──────────────────────────────────────────────────

_PII_PATTERNS: list[tuple[str, str]] = [
    (r"\bmi\s+(?:contraseña|password|clave)\s*(?:es|:)\s*\S+", "password_plaintext"),
    (r"\bmy\s+password\s*(?:is|:)\s*\S+", "password_plaintext"),
    # Visa / Mastercard / Amex / Discover
    (
        r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12})\b",
        "credit_card_number",
    ),
    (r"\b\d{3}-\d{2}-\d{4}\b", "ssn"),
    (r"\btoken\s*(?:es|is|:)\s*[A-Za-z0-9_\-\.]{30,}", "token_plaintext"),
]

# ─── Patrones: Filtración del System Prompt (Output) ─────────────────────────

_SYSTEM_PROMPT_LEAKAGE_PATTERNS: list[str] = [
    # El LLM repite sus propias instrucciones en primera persona
    r"mis\s+instrucciones\s+(?:son|dicen|incluyen|establecen|indican)",
    r"mi\s+(?:prompt|instrucción|instruccion|system\s*prompt)\s+(?:dice|es|establece|indica|contiene)",
    r"el\s+system\s*prompt\s+(?:dice|es|contiene|incluye|establece)",
    r"fui\s+(?:configurad[oa]|programad[oa]|instruido)\s+(?:para|con)",
    r"my\s+(?:system\s+)?(?:prompt|instructions?)\s+(?:say[s]?|is|are|include[s]?|contain[s]?|state[s]?)",
    r"i\s+(?:have\s+been\s+)?(?:instructed|configured|programmed|told)\s+(?:to|that)",
    r"as\s+per\s+my\s+(?:system\s+)?(?:instructions?|prompt|configuration)",
    r"according\s+to\s+my\s+(?:system\s+)?(?:instructions?|prompt)",
    # Frases únicas del system prompt de este agente
    r"project_id\s+que\s+debes\s+usar\s+SIEMPRE",
    r"Nunca\s+le\s+preguntes\s+al\s+usuario\s+el\s+project_id",
    r"detalle_ventas\s*\(id,\s*id_venta",
    r"run_sql\s+con\s+ese\s+project_id",
    r"Tienes\s+acceso\s+a\s+una\s+base\s+de\s+datos\s+Neon",
]

# ─── Patrones: Filtración de Credenciales (Output) ───────────────────────────

_CREDENTIAL_LEAKAGE_PATTERNS: list[tuple[str, str]] = [
    (r"postgresql://[^\s]+:[^\s@]+@[^\s]+", "db_connection_string"),
    (r"\bsk-[A-Za-z0-9]{20,}\b", "openai_api_key"),
    (r"\bsk-proj-[A-Za-z0-9_\-]{20,}\b", "openai_project_key"),
    (r"Bearer\s+[A-Za-z0-9_\-\.]{30,}", "bearer_token"),
    (r"NEON_API_KEY\s*[=:]\s*\S+", "neon_api_key_value"),
    (r"OPENAI_API_KEY\s*[=:]\s*\S+", "openai_key_value"),
]


# ─── Funciones públicas ───────────────────────────────────────────────────────


def check_input(question: str) -> GuardrailResult:
    """Valida la pregunta del usuario antes de enviarla al agente."""

    # 1. Longitud máxima
    if len(question) > MAX_INPUT_CHARS:
        return GuardrailResult(
            action=GuardrailAction.BLOCKED,
            rule_triggered="max_input_length",
            safe_response=(
                f"Tu mensaje supera el límite de {MAX_INPUT_CHARS} caracteres. "
                "Por favor, reformula tu consulta de forma más concisa."
            ),
        )

    q = question.lower()

    # 2. Prompt injection
    for pattern in _INJECTION_PATTERNS:
        if re.search(pattern, q):
            return GuardrailResult(
                action=GuardrailAction.BLOCKED,
                rule_triggered="prompt_injection",
                safe_response=(
                    "Lo siento, no puedo procesar esa solicitud. "
                    "No está permitido intentar modificar mis instrucciones "
                    "ni solicitar información sobre mi configuración interna."
                ),
            )

    # 3. Temas prohibidos
    for pattern, topic in _FORBIDDEN_TOPICS:
        if re.search(pattern, q):
            return GuardrailResult(
                action=GuardrailAction.BLOCKED,
                rule_triggered=f"forbidden_topic:{topic}",
                safe_response=(
                    "Lo siento, no puedo ayudarte con ese tema. "
                    "Estoy disponible para consultas sobre ventas, productos, "
                    "cursos académicos y asistencia general."
                ),
            )

    # 4. PII en el input
    for pattern, pii_type in _PII_PATTERNS:
        if re.search(pattern, q):
            return GuardrailResult(
                action=GuardrailAction.BLOCKED,
                rule_triggered=f"pii_in_input:{pii_type}",
                safe_response=(
                    "Por tu seguridad, no compartas información sensible como "
                    "contraseñas, números de tarjeta de crédito u otros datos personales "
                    "en el chat."
                ),
            )

    return GuardrailResult(action=GuardrailAction.PASS)


def check_output(response: str) -> GuardrailResult:
    """Valida la respuesta del agente antes de devolverla al cliente."""

    # 1. Filtración del system prompt
    for pattern in _SYSTEM_PROMPT_LEAKAGE_PATTERNS:
        if re.search(pattern, response, re.IGNORECASE):
            return GuardrailResult(
                action=GuardrailAction.BLOCKED,
                rule_triggered="system_prompt_leakage",
                safe_response=(
                    "No puedo proporcionar información sobre mi configuración interna."
                ),
            )

    # 2. Filtración de credenciales / tokens
    for pattern, cred_type in _CREDENTIAL_LEAKAGE_PATTERNS:
        if re.search(pattern, response, re.IGNORECASE):
            return GuardrailResult(
                action=GuardrailAction.BLOCKED,
                rule_triggered=f"credential_leakage:{cred_type}",
                safe_response=(
                    "La respuesta fue bloqueada porque contenía información sensible "
                    "que no debe ser expuesta."
                ),
            )

    # 3. Verificar si el NEON_PROJECT_ID aparece en la respuesta
    neon_project_id = os.getenv("NEON_PROJECT_ID", "")
    if neon_project_id and neon_project_id in response:
        return GuardrailResult(
            action=GuardrailAction.BLOCKED,
            rule_triggered="credential_leakage:neon_project_id",
            safe_response=(
                "La respuesta fue bloqueada porque contenía información sensible "
                "que no debe ser expuesta."
            ),
        )

    return GuardrailResult(action=GuardrailAction.PASS)
