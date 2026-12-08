import logging

from app.agents.nodes.reporter import reporter_node
from tests.fixtures.incident_fixtures import full_incident_state

logging.basicConfig(level=logging.INFO)


def print_result(update):
    generated = next(
        (entry.detail for entry in update["audit_log"] if entry.event == "report_generated"),
        {},
    )
    mode = generated.get("mode", "unknown")
    print(f"Report mode: {mode}")

    if mode == "fallback":
        fallback = next(
            (entry.detail for entry in update["audit_log"] if entry.event == "report_fallback_used"),
            {},
        )
        print("Warning: LLM generation failed; a deterministic fallback report is available.")
        for reason in fallback.get("reasons", []):
            print(f"  - {reason}")
    elif update.get("error"):
        print(f"Warning: {update['error']}")

    for entry in update["audit_log"]:
        if entry.event == "report_attempt_rejected":
            reasons = "; ".join(entry.detail.get("reasons", []))
            print(f"Rejected attempt {entry.detail['attempt']}: {reasons}")

    print()
    print(update["report"].summary)
    print()
    print(update["report"].recommendations)


def main() -> int:
    update = reporter_node(full_incident_state())
    print_result(update)
    return 0 if update.get("report") is not None else 1


if __name__ == "__main__":
    raise SystemExit(main())