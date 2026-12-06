"""
Response Agent:
Analyzes investigation results and proposes defensive actions.
It never executes actions directly.
"""

from app.agents.state import IncidentState

from app.schemas.enums import (
    ActionType,
    IncidentStatus,
    Verdict,
)

from app.schemas.response import ProposedAction
from app.schemas.incident import AuditEntry


def _select_actions(state: IncidentState) -> list[ProposedAction]:
    """
    Select defensive actions based on investigation results.
    """

    investigation = state["investigation"]
    alert = state["alert"]

    process = alert.process
    reflex_action = alert.reflex_action

    actions = []

    # --------------------------------------------------
    # Case 1: Benign or unknown activity
    # --------------------------------------------------

    if investigation.verdict in (Verdict.BENIGN, Verdict.UNKNOWN):

        actions.append(
            ProposedAction(
                action=ActionType.NO_ACTION,
                rationale=(
                    "No automatic response is recommended because "
                    "the activity is benign or the available evidence "
                    "is insufficient."
                ),
            )
        )

        return actions

    # --------------------------------------------------
    # Case 2: Suspicious or confirmed ransomware activity
    # --------------------------------------------------

    if investigation.verdict in (
        Verdict.SUSPICIOUS,
        Verdict.RANSOMWARE,
    ):

        # Suspend the process if it has not already been suspended.

        if (
            process is not None
            and reflex_action != ActionType.SUSPEND_PROCESS
        ):

            actions.append(
                ProposedAction(
                    action=ActionType.SUSPEND_PROCESS,
                    target=str(process.pid),
                    rationale=(
                        "The investigation identified suspicious "
                        "activity associated with this process. "
                        "Suspending it is a temporary containment measure."
                    ),
                )
            )

        # For confirmed ransomware, propose binary quarantine
        # only when the executable path is available.

        if (
            investigation.verdict == Verdict.RANSOMWARE
            and process is not None
            and process.exe is not None
        ):

            actions.append(
                ProposedAction(
                    action=ActionType.QUARANTINE_BINARY,
                    target=process.exe,
                    rationale=(
                        "The investigation classified the activity "
                        "as ransomware. Quarantining the identified "
                        "executable is proposed to prevent further execution."
                    ),
                )
            )

    # --------------------------------------------------
    # Fallback: No applicable action
    # --------------------------------------------------

    if not actions:

        actions.append(
            ProposedAction(
                action=ActionType.NO_ACTION,
                rationale=(
                    "No safe and applicable response action could "
                    "be selected from the available information."
                ),
            )
        )

    return actions


def response_agent(state: IncidentState) -> dict:
    """
    LangGraph node responsible for proposing incident response actions.
    """

    investigation = state.get("investigation")

    # Step 1: Validate input

    if investigation is None:

        error_message = (
            "Response Agent cannot run: investigation results are missing."
        )

        return {
            "error": error_message,
            "status": IncidentStatus.FAILED,
            "audit_log": [
                AuditEntry(
                    actor="responder",
                    event="response_failed",
                    detail={"reason": error_message},
                )
            ],
        }

    # Step 2: Select appropriate actions

    proposed_actions = _select_actions(state)

    # Step 3: Check whether human approval is required

    needs_approval = any(
        action.requires_approval
        for action in proposed_actions
    )

    # Step 4: Determine incident status

    new_status = (
        IncidentStatus.AWAITING_APPROVAL
        if needs_approval
        else IncidentStatus.RESPONDING
    )

    # Step 5: Create audit entry

    audit_entry = AuditEntry(
        actor="responder",
        event="response_actions_proposed",
        detail={
            "incident_id": state["incident_id"],
            "verdict": investigation.verdict.value,
            "actions": [
                {
                    "action": action.action.value,
                    "target": action.target,
                    "requires_approval": action.requires_approval,
                }
                for action in proposed_actions
            ],
        },
    )

    # Step 6: Return only modified state fields

    return {
        "proposed_actions": proposed_actions,
        "status": new_status,
        "audit_log": [audit_entry],
        "error": None,
    }