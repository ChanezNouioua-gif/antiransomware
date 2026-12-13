"""Nœud de triage : première décision (faux positif ou ransomware ?) sur une Alert.

Déroulement :
  1. le LLM juge l'alerte (sortie structurée = TriageResult) ;
  2. le CODE applique des garde-fous que le LLM ne peut pas contourner ;
  3. le CODE décide du routage (faux positif ou investigation).
Si le LLM tombe en panne, on ne conclut JAMAIS « bénin » : on envoie vers l'investigation.

Le nœud ne renvoie que les clés qu'il modifie (triage, status, audit_log, et error en cas
de panne) : LangGraph les fusionne dans IncidentState.
"""

import logging
from collections.abc import Callable

from langchain_core.language_models.chat_models import BaseChatModel

from app.agents.llm import get_llm
from app.agents.prompts.triage import SYSTEM_PROMPT, build_triage_input
from app.agents.state import IncidentState
from app.config import Settings, get_settings
from app.schemas import Alert, AuditEntry, IncidentStatus, Severity, TriageResult, Verdict

log = logging.getLogger(__name__)

_SEVERITY_RANK = {Severity.LOW: 0, Severity.MEDIUM: 1, Severity.HIGH: 2, Severity.CRITICAL: 3}


# --------------------------------------------------------------------------- règles en code
def has_strong_signal(alert: Alert) -> bool:
    """Canari touché ou signature ClamAV : signaux quasi certains, mesurés par du code."""
    s = alert.signals
    return s.canary_triggered or bool(s.clamav_detections)


def apply_guardrails(result: TriageResult, alert: Alert) -> tuple[TriageResult, list[str]]:
    """Corrige une réponse du LLM qui contredirait un signal fort.

    Retourne (résultat, liste des corrections faites). Ne touche à rien sans signal fort.
    """
    corrections: list[str] = []
    if not has_strong_signal(alert):
        return result, corrections

    update: dict = {}
    if result.verdict == Verdict.BENIGN:
        update["verdict"] = Verdict.SUSPICIOUS
        corrections.append("verdict benign -> suspicious (canari ou ClamAV)")
    if _SEVERITY_RANK[result.severity] < _SEVERITY_RANK[Severity.HIGH]:
        update["severity"] = Severity.HIGH
        corrections.append(f"severity {result.severity.value} -> high")
    if update:
        result = result.model_copy(update=update)
    return result, corrections


def is_false_positive(result: TriageResult, alert: Alert, settings: Settings) -> bool:
    """Routage décidé par le code : bénin, confiant, et aucun signal fort."""
    return (
        result.verdict == Verdict.BENIGN
        and result.confidence >= settings.triage_benign_confidence
        and not has_strong_signal(alert)
    )


def fallback_result(alert: Alert, reason: str) -> TriageResult:
    """Résultat prudent quand le LLM est indisponible : jamais bénin."""
    return TriageResult(
        verdict=Verdict.UNKNOWN,
        confidence=0.0,
        severity=alert.severity_hint,
        reasoning=f"Triage automatique indisponible ({reason}) ; investigation requise par prudence.",
        needs_investigation=True,
    )


# --------------------------------------------------------------------------- nœud
def make_triage_node(
    llm: BaseChatModel | None = None, settings: Settings | None = None
) -> Callable[[IncidentState], dict]:
    """Construit le nœud. Usage dans graph.py : graph.add_node("triage", make_triage_node()).

    Le client est construit pendant le nœud afin que sa configuration puisse
    échouer en sécurité via le même fallback que les erreurs d'appel.
    """
    settings = settings or get_settings()

    def triage_node(state: IncidentState) -> dict:
        alert = state["alert"]
        error: str | None = None
        failure_type: str | None = None
        corrections: list[str] = []

        try:
            structured = (llm or get_llm("triage", settings)).with_structured_output(
                TriageResult
            )
            raw = structured.invoke(
                [("system", SYSTEM_PROMPT), ("user", build_triage_input(alert))]
            )
            result = TriageResult.model_validate(raw)  # lève une erreur si raw est None/invalide
            result, corrections = apply_guardrails(result, alert)
            if corrections:
                note = " [Garde-fou : " + "; ".join(corrections) + "]"
                result = result.model_copy(update={"reasoning": result.reasoning + note})
        except Exception as exc:  # panne réseau, quota, réponse invalide...
            log.warning("Triage LLM failed (%s); continuing to investigation.", type(exc).__name__)
            error = f"triage_llm_failed: {type(exc).__name__}"
            failure_type = type(exc).__name__
            result = fallback_result(alert, type(exc).__name__)

        false_positive = error is None and is_false_positive(result, alert, settings)
        # needs_investigation est fixé par le code, pas par le LLM.
        result = result.model_copy(update={"needs_investigation": not false_positive})

        audit_log = [
            AuditEntry(
                actor="triage",
                event="triage_completed",
                detail={
                    "verdict": result.verdict.value,
                    "confidence": result.confidence,
                    "severity": result.severity.value,
                    "false_positive": false_positive,
                    "guardrails": corrections,
                    "llm_failed": error is not None,
                },
            )
        ]
        if failure_type:
            audit_log.insert(
                0,
                AuditEntry(
                    actor="triage",
                    event=f"triage_failed: {failure_type}",
                    detail={"error_type": failure_type},
                ),
            )

        update: dict = {
            "triage": result,
            "status": IncidentStatus.FALSE_POSITIVE if false_positive else IncidentStatus.INVESTIGATING,
            "audit_log": audit_log,
        }
        if error:
            update["error"] = error
        return update

    return triage_node