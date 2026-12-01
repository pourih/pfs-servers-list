"""Modular pipeline engine, context, stage interface, and workflow definition."""
import src.pipeline.stages  # noqa: F401 - Auto-register all pipeline stages
from src.pipeline.base import STAGE_REGISTRY, Stage, create_stage, register_stage
from src.pipeline.context import NodeCandidate, PipelineContext
from src.pipeline.engine import PipelineEngine, StageConfig, WorkflowDefinition

__all__ = [
    "PipelineContext",
    "NodeCandidate",
    "Stage",
    "register_stage",
    "create_stage",
    "STAGE_REGISTRY",
    "PipelineEngine",
    "StageConfig",
    "WorkflowDefinition",
]
