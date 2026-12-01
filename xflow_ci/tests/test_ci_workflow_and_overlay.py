"""Tests validating GitHub Actions workflow overlay structure, preset hygiene, and zero sync.yml conflict."""
from __future__ import annotations

from pathlib import Path
import sys
import yaml

XFLOW_CI_ROOT = Path(__file__).resolve().parent.parent
OVERLAY_ROOT = XFLOW_CI_ROOT.parent
if str(XFLOW_CI_ROOT) not in sys.path:
    sys.path.insert(0, str(XFLOW_CI_ROOT))

from src.core.config import load_config
from src.pipeline.base import STAGE_REGISTRY, create_stage
from src.pipeline.engine import PipelineEngine

EXPECTED_WORKFLOWS = [
    "scratch",
    "audit",
    "identify",
    "stability",
    "greynoise",
    "speed-test",
    "subrank",
]

PUBLISHING_WORKFLOWS = [
    "scratch",
    "audit",
    "identify",
    "stability",
    "greynoise",
    "speed-test",
]

FORBIDDEN_SYNC_FILES = [
    "verified.txt",
    "pfs_servers.txt",
    "lms.txt",
    "clean.txt",
    "names.json",
    "scripts/merge.py",
    "scripts/rename.py",
    "sync.yml",
]


def test_github_workflow_yaml_structure_and_isolation():
    """Validate .github/workflows/xflow.yml triggers, actions versions, masking, and push loop."""
    wf_path = OVERLAY_ROOT / ".github" / "workflows" / "xflow.yml"
    assert wf_path.is_file(), f"Missing workflow file: {wf_path}"

    raw_text = wf_path.read_text(encoding="utf-8")
    data = yaml.safe_load(raw_text)
    assert isinstance(data, dict)

    # Triggers (PyYAML may parse top-level key 'on' as boolean True if unquoted)
    on_block = data.get("on") if "on" in data else data.get(True)
    assert isinstance(on_block, dict)
    assert on_block["schedule"] == [{"cron": "20 */6 * * *"}]

    dispatch_inputs = on_block["workflow_dispatch"]["inputs"]
    assert dispatch_inputs["workflow"]["type"] == "choice"
    assert dispatch_inputs["workflow"]["default"] == "scratch"
    assert dispatch_inputs["workflow"]["options"] == EXPECTED_WORKFLOWS
    assert dispatch_inputs["min_nodes"]["default"] == "1"

    assert data["permissions"] == {"contents": "write"}
    assert data["concurrency"] == {"group": "xflow-ci", "cancel-in-progress": False}

    job = data["jobs"]["run-xflow"]
    assert job["runs-on"] == "ubuntu-latest"
    assert job["timeout-minutes"] == 45

    steps = job["steps"]
    uses_list = [s.get("uses") for s in steps if s.get("uses")]
    assert "actions/checkout@v7" in uses_list
    assert "actions/setup-python@v7" in uses_list
    assert uses_list.count("actions/cache@v6") == 1
    cache_step = next(s for s in steps if s.get("uses") == "actions/cache@v6")
    assert cache_step["with"]["path"] == "xflow_ci/bin/xray"
    assert "actions/upload-artifact@v7" in uses_list

    # Orphan branch xflow-state restore and save steps
    restore_step = next(s for s in steps if s.get("id") == "restore_state")
    assert "git fetch --depth=1 origin xflow-state" in restore_step["run"]
    assert "xflow_ci/data/xrayflow.db" in restore_step["run"]

    save_step = next(s for s in steps if s["name"] == "Save SQLite state to xflow-state")
    assert save_step["if"] == "success()"
    save_script = save_step["run"]
    assert "PRAGMA quick_check;" in save_script
    assert 'if [ "${CURRENT_STATE_SHA}" != "${BASE_STATE_SHA}" ]' in save_script
    assert "::warning::origin/xflow-state changed during run" in save_script
    assert 'git -C "${STATE_DIR}" checkout --orphan xflow-state' in save_script
    assert 'git -C "${STATE_DIR}" config user.name "github-actions[bot]"' in save_script
    assert 'git -C "${STATE_DIR}" config user.email "41898282+github-actions[bot]@users.noreply.github.com"' in save_script
    assert "push --force origin xflow-state" in save_script

    # Per-line secret masking for multi-line XFLOW_EXTRA_SUBSCRIPTIONS + API/release tokens
    run_step = next(s for s in steps if s.get("id") == "xflow_run")
    run_script = run_step["run"]
    assert "while IFS= read -r sub_line" in run_script
    assert "::add-mask::${trimmed}" in run_script
    assert "::add-mask::${GREYNOISE_API_KEY}" in run_script
    assert "::add-mask::${XFLOW_GH_RELEASE_TOKEN}" in run_script
    # Single-pass metadata extraction using GITHUB_WORKSPACE/xflow_ci/results/run_meta.json
    assert "--config xflow_ci/config.yaml" in run_script
    assert 'META_FILE="${GITHUB_WORKSPACE}/xflow_ci/results/run_meta.json"' in run_script
    assert '--meta-out "${META_FILE}"' in run_script
    assert "read_meta()" not in run_script
    assert 'os.environ["GITHUB_OUTPUT"]' in run_script
    assert '"blacklist_additions_count"' in run_script

    # Conflict-proof 4-attempt push loop decoupled for xflow.txt OR blacklist.txt
    publish_step = next(s for s in steps if "Publish xflow.txt" in s["name"])
    assert "steps.xflow_run.outputs.publish_output == 'true'" in publish_step["if"]
    assert "blacklist_additions_count" in publish_step["if"]
    pub_script = publish_step["run"]
    assert "for attempt in 1 2 3 4" in pub_script
    assert 'git fetch origin "${BRANCH}"' in pub_script
    assert 'git reset --hard "origin/${BRANCH}"' in pub_script
    assert "git add xflow.txt" in pub_script
    assert "git add xflow_ci/data/blacklist.txt" in pub_script
    assert "git push origin" in pub_script

    # Artifact upload runs always
    upload_step = next(s for s in steps if s.get("uses") == "actions/upload-artifact@v7")
    assert upload_step["if"] == "always()"
    assert upload_step["with"]["path"] == "xflow_ci/results/"
    assert upload_step["with"]["retention-days"] == 7

    # Zero overlap with sync.yml files
    for forbidden in FORBIDDEN_SYNC_FILES:
        assert forbidden not in raw_text


def test_ci_config_and_gitignore_contract():
    """Verify xflow_ci/config.yaml defaults and .gitignore WAL/binary exclusions."""
    cfg = load_config(XFLOW_CI_ROOT / "config.yaml")
    assert cfg.general.node_prefix == "xFlowOnline"
    assert cfg.paths.output_file.name == "candidate_xflow.txt"
    assert cfg.paths.database_path.name == "xrayflow.db"
    assert cfg.paths.subscriptions_file.name == "subscriptions.txt"

    gi_path = XFLOW_CI_ROOT / ".gitignore"
    assert gi_path.is_file()
    gi_lines = {line.strip() for line in gi_path.read_text(encoding="utf-8").splitlines() if line.strip()}
    assert "data/xrayflow.db*" in gi_lines
    assert "bin/xray" in gi_lines
    assert "results/*" in gi_lines
    assert "!results/.gitkeep" in gi_lines
    assert "__pycache__/" in gi_lines


def test_all_seven_ci_workflow_presets_have_no_absent_input_dependency():
    """Audit all 7 presets: no 'input' source, bounded caps, valid stages, unified exports."""
    workflows_dir = XFLOW_CI_ROOT / "workflows"
    for wf_name in EXPECTED_WORKFLOWS:
        wf_path = workflows_dir / f"{wf_name}.yaml"
        assert wf_path.is_file(), f"Missing preset: {wf_path}"
        wf = PipelineEngine.load_workflow(wf_path)
        assert wf.name == wf_name
        stages = wf.get_stages()
        assert stages

        for sc in stages:
            assert sc.stage in STAGE_REGISTRY
            create_stage(sc.stage, sc.params)

        ingest_stage = next(s for s in stages if s.stage == "ingest")
        from_sources = ingest_stage.params.get("from", [])
        assert "input" not in from_sources, f"{wf_name}.yaml must not depend on absent data/input.txt"

        export_stage = next(s for s in stages if s.stage == "export")
        if wf_name in PUBLISHING_WORKFLOWS:
            assert export_stage.params.get("target_file") == "output"
            remark_stages = [s for s in stages if s.stage == "remark"]
            assert remark_stages, f"{wf_name}.yaml must format remarks with xFlowOnline prefix"
            assert "{prefix}" in remark_stages[0].params.get("template", "")
        else:
            assert export_stage.params.get("target_file") is None
            assert export_stage.params.get("export_subrank_csv") == "results/ranked_subscriptions.csv"


def test_seed_data_files_are_sanitized_and_isolated():
    """Ensure subscriptions.txt excludes pfs_servers.txt and xflow.txt, and data has zero secrets."""
    subs_path = XFLOW_CI_ROOT / "data" / "subscriptions.txt"
    blacklist_path = XFLOW_CI_ROOT / "data" / "blacklist.txt"
    assert subs_path.is_file()
    assert blacklist_path.is_file()

    subs_text = subs_path.read_text(encoding="utf-8")
    active_urls = [
        line.strip()
        for line in subs_text.splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    assert active_urls
    assert "https://raw.githubusercontent.com/pourih/pfs-servers-list/refs/heads/main/storage.txt" in active_urls
    assert "https://raw.githubusercontent.com/HakurouKen/free-node/refs/heads/main/public" in active_urls
    assert all("pfs_servers.txt" not in u for u in active_urls)
    assert all("xflow.txt" not in u for u in active_urls)
    assert all("token=" not in line.lower() for line in subs_text.splitlines())

    bl_text = blacklist_path.read_text(encoding="utf-8")
    assert "://" not in bl_text
    assert "token=" not in bl_text.lower()


def test_xflow_yml_metadata_extraction_under_declared_working_dir(tmp_path: Path):
    """Execute exact metadata-extraction Python snippet from xflow.yml under step working directory."""
    import json
    import os
    import re
    import subprocess

    wf_path = OVERLAY_ROOT / ".github" / "workflows" / "xflow.yml"
    data = yaml.safe_load(wf_path.read_text(encoding="utf-8"))
    run_step = next(s for s in data["jobs"]["run-xflow"]["steps"] if s.get("id") == "xflow_run")
    assert "working-directory" not in run_step  # Declared working directory is repository root ($GITHUB_WORKSPACE)

    m = re.search(r"META_FILE=\"\$\{META_FILE\}\" python - <<'PY'\n(.*?)\n\s*PY", run_step["run"], re.DOTALL)
    assert m is not None, "Could not locate Python metadata extraction heredoc in xflow.yml"
    import textwrap
    py_snippet = textwrap.dedent(m.group(1))

    workspace = tmp_path / "repo_root"
    meta_file = workspace / "xflow_ci" / "results" / "run_meta.json"
    gh_output = tmp_path / "github_output.txt"
    gh_output.write_text("", encoding="utf-8")

    # 1. Missing run_meta.json must fail loudly (non-zero exit)
    env = {
        **os.environ,
        "GITHUB_WORKSPACE": str(workspace),
        "GITHUB_OUTPUT": str(gh_output),
        "META_FILE": str(meta_file),
    }
    workspace.mkdir(parents=True, exist_ok=True)
    missing_res = subprocess.run(
        [sys.executable, "-c", py_snippet],
        cwd=str(workspace),
        env=env,
        capture_output=True,
        text=True,
    )
    assert missing_res.returncode != 0
    assert "::error::Missing run metadata file" in missing_res.stderr

    # 2. Populated run_meta.json populates GITHUB_OUTPUT cleanly
    meta_file.parent.mkdir(parents=True, exist_ok=True)
    meta_file.write_text(
        json.dumps(
            {
                "publish_output": True,
                "status": "success",
                "surviving_count": 5,
                "workflow": "scratch",
            }
        ),
        encoding="utf-8",
    )
    ok_res = subprocess.run(
        [sys.executable, "-c", py_snippet],
        cwd=str(workspace),
        env=env,
        capture_output=True,
        text=True,
    )
    assert ok_res.returncode == 0, ok_res.stderr
    output_lines = dict(line.split("=", 1) for line in gh_output.read_text(encoding="utf-8").splitlines() if "=" in line)
    assert output_lines == {
        "publish_output": "true",
        "status": "success",
        "surviving_count": "5",
        "workflow": "scratch",
        "blacklist_additions_count": "",
    }


def test_xflow_yml_blacklist_merge_handles_missing_trailing_newline(tmp_path: Path):
    """Verify the blacklist merge snippet in xflow.yml preserves manual entries and adds newline separator."""
    import os
    import re
    import subprocess
    import textwrap

    wf_path = OVERLAY_ROOT / ".github" / "workflows" / "xflow.yml"
    data = yaml.safe_load(wf_path.read_text(encoding="utf-8"))
    pub_step = next(s for s in data["jobs"]["run-xflow"]["steps"] if "Publish xflow.txt" in s["name"])
    m = re.search(r"BLACKLIST_COPY=\"\$\{BLACKLIST_COPY\}\" python - <<'PY'\n(.*?)\n\s*PY", pub_step["run"], re.DOTALL)
    assert m is not None
    merge_snippet = textwrap.dedent(m.group(1))

    workspace = tmp_path / "repo"
    bl_target = workspace / "xflow_ci" / "data" / "blacklist.txt"
    bl_target.parent.mkdir(parents=True, exist_ok=True)
    # Existing file intentionally lacks trailing newline
    bl_target.write_text("1.2.3.4  # Manual entry", encoding="utf-8")

    additions_file = tmp_path / "blacklist_additions.txt"
    additions_file.write_text(
        "1.2.3.4  # Duplicate should be skipped\n203.0.113.55  # Auto-blacklisted\n",
        encoding="utf-8",
    )

    res = subprocess.run(
        [sys.executable, "-c", merge_snippet],
        cwd=str(workspace),
        env={**os.environ, "BLACKLIST_COPY": str(additions_file)},
        capture_output=True,
        text=True,
    )
    assert res.returncode == 0, res.stderr
    assert bl_target.read_text(encoding="utf-8") == (
        "1.2.3.4  # Manual entry\n203.0.113.55  # Auto-blacklisted\n"
    )
