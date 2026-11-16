"""Explicit offline fixtures for examples and public SDK integration tests.

No model server, vector server, credential or production effect is contacted.
These fixtures are never selected by the service configuration or on outages.
"""

from __future__ import annotations

import copy
import json
from collections import deque
from pathlib import Path
from typing import Any

from continuum_agent import (
    AgentConfig,
    AgentSDK,
    AsyncToolConfig,
    Completion,
    DatabaseConfig,
    EmbeddingConfig,
    MemoryConfig,
    SDKConfig,
)


class ScriptedModel:
    def __init__(self, replies: list[Completion]) -> None:
        self.replies = deque(replies)
        self.requests: list[list[dict[str, Any]]] = []

    async def complete(self, messages, *, tools=None, max_output_tokens=1000, summarizing=False):
        self.requests.append(copy.deepcopy(messages))
        if summarizing or not self.replies:
            raise AssertionError("The offline fixture has no scripted response for this model call.")
        return self.replies.popleft()


def tool_call(name: str, arguments: dict[str, Any], call_id: str = "call-1") -> Completion:
    return Completion(
        "",
        "",
        [
            {
                "id": call_id,
                "type": "function",
                "function": {
                    "name": name,
                    "arguments": json.dumps(arguments),
                },
            }
        ],
        "tool_calls",
    )


class OfflineEmbedder:
    infrastructure_identity = "authorization.offline.embedding.v1"

    async def embed(self, texts: list[str]) -> list[list[float]]:
        raise AssertionError("History search is disabled in this offline fixture.")


class OfflineIndex:
    infrastructure_identity = "authorization.offline.index.v1"

    async def initialize(self) -> None:
        pass

    async def close(self) -> None:
        pass

    async def upsert_lexical(self, conversation_id, chunks) -> None:
        raise AssertionError("History search is disabled in this offline fixture.")

    async def delete(self, conversation_id, ids) -> None:
        pass

    async def update_dense(self, conversation_id, point_id, vector) -> None:
        raise AssertionError("History search is disabled in this offline fixture.")

    async def search(self, scopes, query, **kwargs):
        raise AssertionError("History search is disabled in this offline fixture.")

    async def delete_conversation(self, conversation_id) -> None:
        pass

    async def point_ids(self, conversation_id) -> set[str]:
        return set()


class OfflineCounter:
    def count(self, messages, tools=None) -> int:
        return (len(json.dumps({"messages": messages, "tools": tools or []})) + 3) // 4


def offline_config(directory: Path, *, background: bool = False) -> SDKConfig:
    return SDKConfig(
        database=DatabaseConfig(url="sqlite:///" + str(directory / "sdk.db"), auto_migrate=True),
        embedding=EmbeddingConfig(dimensions=4),
        memory=MemoryConfig(embedding_workers=0, history_search=False),
        agent=AgentConfig(
            context_window=32768, max_output_tokens=1000, summary_output_tokens=2000, safety_tokens=100
        ),
        async_tools=AsyncToolConfig(enabled=background, scheduler_poll_seconds=0.05),
    )


def offline_worker(config: SDKConfig, model: ScriptedModel, **kwargs: Any) -> AgentSDK:
    return AgentSDK(
        config,
        model=model,
        embedder=OfflineEmbedder(),
        index=OfflineIndex(),
        token_counter=OfflineCounter(),
        default_tools=frozenset(),
        **kwargs,
    )
