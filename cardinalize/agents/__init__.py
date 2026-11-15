"""Graph-of-Agents: specialized agents sharing a blackboard, coordinated by the
orchestrator. Kept deliberately small — heavy multi-agent execution is delegated to
the engine adapters (strix's graph, Pentagi's orchestration); this layer is the
shared state + coordination contract Cardinalize owns.
"""

from cardinalize.agents.graph import AgentNode, Blackboard

__all__ = ["AgentNode", "Blackboard"]
