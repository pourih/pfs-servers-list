"""Abstract pipeline stage interface, stage plugin registry, and shared Xray batch runner."""
from __future__ import annotations

import asyncio
import logging
import time
from abc import ABC, abstractmethod
from typing import Any, Awaitable, Callable, Type

from src.events.models import StageDiagnostic
from src.pipeline.context import NodeCandidate, PipelineContext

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


async def run_xray_batches(
    ctx: PipelineContext,
    stage_name: str,
    candidates: list[NodeCandidate],
    batch_size: int,
    concurrency: int,
    runner_cls: Any,
    builder_fn: Any,
    worker_fn: Callable[[NodeCandidate, int, asyncio.Semaphore, int, int], Awaitable[Any]],
    on_batch_error: Callable[[list[NodeCandidate], int, int, Exception], Awaitable[Any] | Any] | None = None,
    stop_check: Callable[[], bool] | None = None,
) -> None:
    """Chunk candidates across XrayBatchRunner instances and execute worker_fn concurrently."""
    total_batches = (len(candidates) + batch_size - 1) // batch_size
    base_port = ctx.config.xray.base_socks_port
    startup_timeout = ctx.config.xray.startup_timeout_sec

    for batch_idx in range(total_batches):
        if stop_check and stop_check():
            break

        batch = candidates[batch_idx * batch_size : (batch_idx + 1) * batch_size]
        xray_cfg, port_map = builder_fn([c.node for c in batch], base_socks_port=base_port)
        t_batch = time.perf_counter()
        try:
            async with runner_cls(ctx.xray_binary, xray_cfg, port_map, startup_timeout_sec=startup_timeout):
                sem = asyncio.Semaphore(concurrency)
                tasks = [
                    worker_fn(c, port_map[c.node_id], sem, batch_idx + 1, total_batches)
                    for c in batch
                    if c.node_id in port_map
                ]
                await asyncio.gather(*tasks, return_exceptions=True)
        except Exception as err:
            logger.error("%s batch %d/%d startup error: %s", stage_name, batch_idx + 1, total_batches, err)
            ctx.event_bus.publish(StageDiagnostic(
                stage_name=stage_name,
                severity="error",
                title=f"Xray Batch {batch_idx + 1}/{total_batches} Startup Failure",
                detail=f"{len(batch)} node(s) in batch could not be probed.",
                error=str(err),
                target=f"batch_{batch_idx + 1} (ports {base_port}+, binary: {ctx.xray_binary})",
                affected_count=len(batch),
                elapsed_sec=round(time.perf_counter() - t_batch, 2),
            ))
            if on_batch_error is not None:
                res = on_batch_error(batch, batch_idx + 1, total_batches, err)
                if asyncio.iscoroutine(res):
                    await res
