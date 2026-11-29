
from app.agents.nodes.investigator import _llm_result

evidence = {
    "alert": {
        "incident_id": "TEST-002",
        "triggered_rules": [
            "mass_modification",
            "high_entropy",
            "extension_change"
        ],
        "signals": {
            "files_modified": 150,
            "mean_entropy": 7.85,
            "canary_triggered": False
        }
    },
    "triage": {
        "verdict": "suspicious",
        "confidence": 0.90,
        "reasoning": "High volume of modifications and entropy."
    },
    "file_facts": [],
    "clamav": {
        "status": "unavailable",
        "results": []
    },
    "baseline": {
        "status": "completed",
        "results": []
    }
}

result = _llm_result(evidence)

print("\n--- CLAUDE INVESTIGATION RESULT ---")
print(result.model_dump_json(indent=2))

assert 0 <= result.confidence <= 1
assert isinstance(result.findings, list)

print("\nSUCCESS: Claude returned a valid InvestigationResult!")
