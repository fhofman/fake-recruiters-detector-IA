"""Exporta el grafo compilado a Mermaid (docs/graph.mmd), generado desde el código real."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock

from recruiter_shield.agents.graph import build_graph
from recruiter_shield.agents.state import Deps


def main() -> None:
    deps = Deps(
        settings=MagicMock(),
        llm=MagicMock(),
        inspect_repository=MagicMock(),
        fetch_document=MagicMock(),
        lookup_domain=MagicMock(),
        search_knowledge_base=MagicMock(),
    )
    mermaid = build_graph(deps).get_graph().draw_mermaid()
    out = Path("docs/graph.mmd")
    out.parent.mkdir(exist_ok=True)
    out.write_text(mermaid)
    print(mermaid)


if __name__ == "__main__":
    main()
