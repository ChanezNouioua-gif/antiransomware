from langgraph.graph import StateGraph, START, END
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
         self.app = self.graph.compile()