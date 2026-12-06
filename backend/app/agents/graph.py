""" from langgraph.graph import StateGraph, START, END
from .state import  IncidentState
from .nodes import reporter , investigator , respondar , tirage
class AgentGraph():
    def __init__(self):
         agents = [ 
               ("tirage", tirage),
                 ("investigator", investigator),
                     ("reporter", reporter)
                   ]
         self.graph = StateGraph(IncidentState)
         for name, agent in agents:
              self.graph.add_node(name, agent)

         agent_names = [name for name, agent in agents]
         self.graph.add_edge(START, agent_names[0])
         for current, next_agent in zip(agent_names, agent_names[1:]):
               self.graph.add_edge(current, next_agent)

         self.graph.add_edge(agent_names[-1], END)
         self.app = self.graph.compile() """



from langgraph.graph import StateGraph, START, END

from .state import IncidentState
from .nodes.triage import make_triage_node
from .nodes.investigator import investigation_node
from .nodes.respondar import response_agent

from app.schemas.enums import IncidentStatus


class AgentGraph:

    def __init__(self):

        # 1. Create the graph using our shared state
        self.graph = StateGraph(IncidentState)

        # 2. Create and register the agents
        self.graph.add_node("triage", make_triage_node())
        self.graph.add_node("investigator", investigation_node)
        self.graph.add_node("responder", response_agent)

        # 3. Start with Triage
        self.graph.add_edge(START, "triage")

        # 4. Decide what happens after Triage
        def route_after_triage(state: IncidentState):

            triage_result = state.get("triage")

            if (
                triage_result is not None
                and not triage_result.needs_investigation
            ):
                return "end"

            return "investigator"

        self.graph.add_conditional_edges(
            "triage",
            route_after_triage,
            {
                "investigator": "investigator",
                "end": END
            }
        )

        # 5. Continue the investigation and response
        self.graph.add_edge("investigator", "responder")

        # 6. End temporarily after the Response Agent
        self.graph.add_edge("responder", END)

        # 7. Compile the graph
        self.app = self.graph.compile()
