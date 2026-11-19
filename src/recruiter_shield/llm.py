"""Abstracción mínima sobre el chat model: salidas estructuradas validadas con Pydantic.

El proveedor/modelo se elige por variable de entorno (LLM_MODEL='openai:gpt-4.1-mini',
'anthropic:claude-sonnet-4-5', etc.) usando langchain.init_chat_model. Toda llamada es async.
"""

from __future__ import annotations

from typing import Protocol, TypeVar

from langchain.chat_models import init_chat_model
from langchain_core.language_models import BaseChatModel
from langchain_core.messages import HumanMessage, SystemMessage
from pydantic import BaseModel

from recruiter_shield.config import Settings

T = TypeVar("T", bound=BaseModel)


class StructuredLLM(Protocol):
    async def structured(self, schema: type[T], system: str, user: str, *, name: str) -> T: ...


class ChatModelLLM:
    def __init__(self, model: BaseChatModel) -> None:
        self._model = model

    async def structured(self, schema: type[T], system: str, user: str, *, name: str) -> T:
        runnable = self._model.with_structured_output(schema, method="function_calling")
        result = await runnable.ainvoke(
            [SystemMessage(content=system), HumanMessage(content=user)],
            config={"run_name": name, "tags": [name]},
        )
        # with_structured_output ya devuelve una instancia validada; revalidamos por si el proveedor devuelve dict
        return result if isinstance(result, schema) else schema.model_validate(result)


def build_llm(settings: Settings) -> ChatModelLLM:
    model = init_chat_model(
        settings.llm_model,
        temperature=settings.llm_temperature,
        timeout=settings.llm_timeout_s,
        max_retries=settings.llm_max_retries,
    )
    return ChatModelLLM(model)
