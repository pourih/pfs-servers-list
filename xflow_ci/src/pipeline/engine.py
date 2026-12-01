"""YAML workflow loader and asynchronous pipeline execution engine."""
from __future__ import annotations

import logging
from pathlib import Path
import time
from typing import Any
import yaml
from pydantic import BaseModel, Field, model_validator

from src.core.config import AppConfig
from src.data.db import Database
from src.events.bus import EventBus
from src.events.models import PipelineFailed, StageFinished, StageStarted
from src.pipeline.base import create_stage
from src.pipeline.context import PipelineContext

logger = logging.getLogger(__name__)


class StageConfig(BaseModel):
    """Declarative specification for an individual workflow stage."""
    stage: str
    params: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="before")
    @classmethod
    def _normalize_dict(cls, data: Any) -> Any:
        if isinstance(data, str):
            return {"stage": data, "params": {}}
        if isinstance(data, dict):
            raw = dict(data)
            stage_name = raw.pop("stage", None) or raw.pop("name", None)
            if not stage_name and len(raw) == 1:
                k, v = next(iter(raw.items()))
                stage_name = k
                if isinstance(v, dict):
                    raw = dict(v)
                else:
                    raw = {}
            if not stage_name:
                raise ValueError("Stage configuration must define a 'stage' name.")
            explicit_params = raw.pop("params", {})
            if not isinstance(explicit_params, dict):
                explicit_params = {}
            # Merge any remaining top-level keys into params
            explicit_params.update(raw)
            return {"stage": stage_name, "params": explicit_params}
        return data


class WorkflowDefinition(BaseModel):
    """Schema representing an executable YAML-driven pipeline workflow."""
    name: str
    description: str = ""
    pipeline: list[dict[str, Any]] = Field(default_factory=list)

    def get_stages(self) -> list[StageConfig]:
        """Convert raw pipeline entries into validated StageConfig instances."""
        return [StageConfig.model_validate(item) for item in self.pipeline]


class PipelineEngine:
    """Orchestrates loading and execution of declarative workflows over PipelineContext."""

    def __init__(
        self,
        config: AppConfig,
        db: Database,
        event_bus: EventBus,
        xray_binary: Path,
    ) -> None:
        self.config = config
        self.db = db
        self.event_bus = event_bus
        self.xray_binary = Path(xray_binary)
        self.active_context: PipelineContext | None = None

    @staticmethod
    def load_workflow(yaml_path: str | Path) -> WorkflowDefinition:
        """Parse a YAML workflow file into a validated WorkflowDefinition."""
        path = Path(yaml_path)
        if not path.is_file():
            raise FileNotFoundError(f"Workflow YAML file not found: {path}")

        with open(path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f) or {}

        return WorkflowDefinition.model_validate(data)

    async def run_workflow(self, workflow: WorkflowDefinition) -> PipelineContext:
        """
        Execute all configured stages in the workflow sequentially.
        Publishes StageStarted and StageFinished lifecycle domain events.
        """
        ctx = PipelineContext(
            config=self.config,
            db=self.db,
            event_bus=self.event_bus,
            xray_binary=self.xray_binary,
            workflow_name=workflow.name,
        )
        self.active_context = ctx

        stages = workflow.get_stages()
        logger.info("Starting workflow '%s' with %d stage(s)", workflow.name, len(stages))

        total_stages = len(stages)
        for stage_idx, step in enumerate(stages, start=1):
            stage_name = step.stage
            params = step.params
            initial_count = len(ctx.candidates)
            display_name = str(params.get("label") or stage_name)
            stage_t0 = time.perf_counter()

            # 1. Instantiate the registered stage
            stage_instance = create_stage(stage_name, params)

            # 2. Emit StageStarted event
            self.event_bus.publish(
                StageStarted(
                    stage_name=display_name,
                    total_items=initial_count,
                    stage_index=stage_idx,
                    total_stages=total_stages,
                    stage_type=stage_name,
                    params=dict(params),
                )
            )

            # 3. Execute the stage
            try:
                ctx = await stage_instance.execute(ctx)
            except Exception as err:
                stage_elapsed = time.perf_counter() - stage_t0
                self.event_bus.publish(
                    PipelineFailed(
                        stage_name=display_name,
                        stage_index=stage_idx,
                        total_stages=total_stages,
                        error_type=type(err).__name__,
                        error_message=str(err),
                        elapsed_sec=stage_elapsed,
                    )
                )
                logger.error("Error executing stage '%s': %s", stage_name, err, exc_info=True)
                raise

            stage_elapsed = time.perf_counter() - stage_t0
            passed_count = len(ctx.candidates)
            failed_count = max(0, initial_count - passed_count)
            throughput = (
                round(initial_count / stage_elapsed, 2)
                if stage_elapsed > 0 and initial_count > 0
                else None
            )

            # 4. Emit StageFinished event
            self.event_bus.publish(
                StageFinished(
                    stage_name=display_name,
                    passed_items=passed_count,
                    failed_items=failed_count,
                    elapsed_sec=round(stage_elapsed, 3),
                    throughput_per_sec=throughput,
                )
            )

        logger.info(
            "Workflow '%s' finished successfully. Qualified candidates: %d",
            workflow.name,
            len(ctx.candidates),
        )
        return ctx
