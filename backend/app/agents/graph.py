"""LangGraph workflow that connects triage, investigation, response and reporting."""

from langgraph.graph import END, START, StateGraph

from app.agents.nodes.investigator import make_investigator_node
from app.agents.nodes.reporter import make_reporter_node
from app.agents.nodes.respondar import response_agent
from app.agents.nodes.triage import make_triage_node
from app.agents.state import IncidentState
from app.config import Settings, get_settings
from app.schemas import IncidentStatus


def _route_after_triage(state: IncidentState) -> str:
    if state.get("status") == IncidentStatus.FALSE_POSITIVE:
        return "report"
    return "investigator"


def build_graph(*, llm=None, settings: Settings | None = None):
    """Build the workflow; an injected LLM is shared by all LLM-backed nodes."""
    resolved_settings = settings or get_settings()
    workflow = StateGraph(IncidentState)
    workflow.add_node("triage", make_triage_node(llm=llm, settings=resolved_settings))
    workflow.add_node(
        "investigator",
        make_investigator_node(llm=llm, settings=resolved_settings),
    )
    workflow.add_node("response", response_agent)
    workflow.add_node(
        "report",
        make_reporter_node(llm=llm, settings=resolved_settings),
    )

    workflow.add_edge(START, "triage")
    workflow.add_conditional_edges(
        "triage",
        _route_after_triage,
        {"investigator": "investigator", "report": "report"},
    )
    workflow.add_edge("investigator", "response")
    workflow.add_edge("response", "report")
    workflow.add_edge("report", END)
    return workflow.compile()


graph = build_graph()