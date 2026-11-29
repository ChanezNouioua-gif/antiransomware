
from unittest.mock import patch

from app.agents.nodes.investigator import investigator_node
from app.schemas.analysis import InvestigationResult
from app.schemas.enums import Verdict


# A harmless simulated alert
fake_alert = {
    "id": "TEST-001",
    "sample_events": [
        {
            "path": "sandbox/test_document.txt",
            "dest_path": None,
        }
    ],
}

# A valid result using one of the actual Verdict enum members
fake_result = InvestigationResult(
    verdict=list(Verdict)[0],
    confidence=0.85,
    findings=[],
    mitre_techniques=[],
    summary="Test investigation completed successfully."
)

# Shared state
fake_state = {
    "incident_id": "TEST-001",
    "alert": fake_alert,
    "triage": None,
}

# Mock evidence collection and LLM
with patch(
    "app.agents.nodes.investigator._prepare_evidence",
    return_value={"test": "evidence"}
), patch(
    "app.agents.nodes.investigator._llm_result",
    return_value=fake_result
):
    result = investigator_node(fake_state)

print("\n--- INVESTIGATOR NODE RESULT ---")
print(result)

assert "investigation" in result
assert isinstance(result["investigation"], InvestigationResult)
assert result["investigation"].summary == (
    "Test investigation completed successfully."
)

print("\nSUCCESS: Investigator node works!")



with patch(
    "app.agents.nodes.investigator._prepare_evidence",
    return_value={
        "alert": {
            "triggered_rules": [
                "mass_modification",
                "high_entropy"
            ],
            "signals": {
                "canary_triggered": False
            }
        },
        "clamav": {"results": []},
    }
), patch(
    "app.agents.nodes.investigator._llm_result",
    side_effect=RuntimeError("Simulated API failure")
):
    fallback_result = investigator_node(fake_state)

print("\n--- FALLBACK TEST ---")
print(fallback_result)

assert "investigation" in fallback_result
assert isinstance(
    fallback_result["investigation"],
    InvestigationResult
)

assert any(
    finding.tool == "deterministic_fallback"
    for finding in fallback_result["investigation"].findings
)

print("\nSUCCESS: Deterministic fallback works!")
