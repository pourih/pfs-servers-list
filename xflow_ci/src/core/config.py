"""Global CI configuration model and loader using Pydantic v2 and PyYAML."""
from __future__ import annotations

from pathlib import Path
from typing import Any
import yaml
from pydantic import BaseModel, Field

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent


class GeneralConfig(BaseModel):
    """General application settings."""
    node_prefix: str = "xFlowOnline"
    log_level: str = "INFO"


class PathsConfig(BaseModel):
    """File and directory paths used across xflow_ci."""
    bin_dir: Path = Path("bin")
    database_path: Path = Path("data/xrayflow.db")
    subscriptions_file: Path = Path("data/subscriptions.txt")
    nodes_file: Path = Path("data/subscriptions.txt")
    input_file: Path = Path("data/subscriptions.txt")
    output_file: Path = Path("results/candidate_xflow.txt")
    blacklist_file: Path = Path("data/blacklist.txt")
    results_dir: Path = Path("results")

    def resolve_relative_to(self, base_dir: Path) -> None:
        """Anchor all relative Path fields against base_dir."""
        for field_name in (
            "bin_dir",
            "database_path",
            "subscriptions_file",
            "nodes_file",
            "input_file",
            "output_file",
            "blacklist_file",
            "results_dir",
        ):
            val = getattr(self, field_name)
            path_val = Path(val)
            if not path_val.is_absolute():
                setattr(self, field_name, base_dir / path_val)


class XrayConfig(BaseModel):
    """Xray process execution and port configurations."""
    startup_timeout_sec: float = 5.0
    base_socks_port: int = 20800
    base_http_port: int = 21800


class AppConfig(BaseModel):
    """Unified application configuration schema."""
    general: GeneralConfig = Field(default_factory=GeneralConfig)
    paths: PathsConfig = Field(default_factory=PathsConfig)
    xray: XrayConfig = Field(default_factory=XrayConfig)
    base_dir: Path = Field(default=PROJECT_ROOT, exclude=True)

    def ensure_dirs(self) -> None:
        """Create all parent and target directories referenced in paths."""
        self.paths.bin_dir.mkdir(parents=True, exist_ok=True)
        self.paths.database_path.parent.mkdir(parents=True, exist_ok=True)
        self.paths.subscriptions_file.parent.mkdir(parents=True, exist_ok=True)
        self.paths.output_file.parent.mkdir(parents=True, exist_ok=True)
        self.paths.blacklist_file.parent.mkdir(parents=True, exist_ok=True)
        self.paths.results_dir.mkdir(parents=True, exist_ok=True)


def load_config(path: str | Path | None = None) -> AppConfig:
    """Load configuration from YAML, anchoring relative paths to config directory."""
    if path is None:
        cfg_path = PROJECT_ROOT / "config.yaml"
    else:
        candidate = Path(path)
        if candidate.is_file():
            cfg_path = candidate
        elif str(path) == "config.yaml" and (PROJECT_ROOT / "config.yaml").is_file():
            cfg_path = PROJECT_ROOT / "config.yaml"
        else:
            cfg_path = candidate

    data: dict[str, Any] = {}
    if cfg_path.is_file():
        with open(cfg_path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f) or {}
        base_dir = cfg_path.resolve().parent
    else:
        base_dir = PROJECT_ROOT

    config = AppConfig(**data, base_dir=base_dir)
    config.paths.resolve_relative_to(base_dir)
    config.ensure_dirs()
    return config
