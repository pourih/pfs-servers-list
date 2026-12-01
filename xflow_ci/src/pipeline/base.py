"""Abstract pipeline stage interface and stage plugin registry."""
from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from typing import Any, Callable, Type

from src.pipeline.context import PipelineContext

logger = logging.getLogger(__name__)

STAGE_REGISTRY: dict[str, Type[Stage]] = {}


class Stage(ABC):
    """Abstract base class representing an atomic, composable workflow pipeline stage."""

    stage_name: str = "stage"

    def __init__(self, **params: Any) -> None:
        self.params: dict[str, Any] = params

    @abstractmethod
    async def execute(self, ctx: PipelineContext) -> PipelineContext:
        """
        Execute stage operations on the provided PipelineContext.
        Must return the updated PipelineContext for the subsequent stage.
        """
        raise NotImplementedError


def register_stage(name: str) -> Callable[[Type[Stage]], Type[Stage]]:
    """Decorator registering a Stage subclass into the global registry."""
    def decorator(cls: Type[Stage]) -> Type[Stage]:
        cls.stage_name = name
        STAGE_REGISTRY[name] = cls
        return cls

    return decorator


def create_stage(name: str, params: dict[str, Any] | None = None) -> Stage:
    """Instantiate a registered stage plugin by name with supplied parameters."""
    stage_cls = STAGE_REGISTRY.get(name)
    if stage_cls is None:
        available = ", ".join(sorted(STAGE_REGISTRY.keys()))
        raise KeyError(f"Stage '{name}' is not registered. Available stages: [{available}]")

    stage_params = params or {}
    return stage_cls(**stage_params)
