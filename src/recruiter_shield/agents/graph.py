"""Construcción del grafo LangGraph (patrón Supervisor)."""

from __future__ import annotations

from langgraph.checkpoint.base import BaseCheckpointSaver
from langgraph.graph import END, START, StateGraph
from langgraph.graph.state import CompiledStateGraph

from recruiter_shield.agents.nodes import Nodes
from recruiter_shield.agents.state import AgentState, Deps
from recruiter_shield.schemas import WORKERS


def build_graph(deps: Deps, checkpointer: BaseCheckpointSaver | None = None) -> CompiledStateGraph:
    nodes = Nodes(deps)
    g = StateGraph(AgentState)

    g.add_node("intake", nodes.intake)
    # destinations declara los saltos posibles del Command para dibujar el grafo correctamente
    g.add_node("supervisor", nodes.supervisor, destinations=(*WORKERS, "report_writer"))
    for worker in WORKERS:
        g.add_node(worker, getattr(nodes, worker))
        g.add_edge(worker, "supervisor")
    g.add_node("report_writer", nodes.report_writer)

    g.add_edge(START, "intake")
    g.add_edge("intake", "supervisor")
    g.add_edge("report_writer", END)
    return g.compile(checkpointer=checkpointer, name="recruiter_shield")
