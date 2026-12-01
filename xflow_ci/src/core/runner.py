"""Asynchronous zero-disk Xray batch process runner using stdin configuration injection."""
from __future__ import annotations

import asyncio
import collections
import json
import logging
import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)


class XrayBatchRunner:
    """
    Manages an Xray core subprocess executing a batch of proxy nodes.
    Config is piped directly over stdin with zero temporary files on disk.
    """

    def __init__(
        self,
        xray_binary: Path | str,
        config_dict: dict[str, Any],
        port_map: dict[str, int],
        startup_timeout_sec: float = 5.0,
    ) -> None:
        self.xray_binary = Path(xray_binary)
        self.config_dict = config_dict
        self.port_map = port_map
        self.startup_timeout_sec = startup_timeout_sec
        self.process: asyncio.subprocess.Process | None = None
        self._output_lines: collections.deque[str] = collections.deque(maxlen=100)
        self._drain_task: asyncio.Task[None] | None = None

    async def _drain_output(self) -> None:
        """Continuously read process stdout/stderr to prevent OS pipe blocking."""
        if not self.process or not self.process.stdout:
            return
        try:
            while True:
                line = await self.process.stdout.readline()
                if not line:
                    break
                decoded = line.decode("utf-8", errors="replace").rstrip()
                if decoded:
                    self._output_lines.append(decoded)
        except Exception:
            pass

    async def __aenter__(self) -> XrayBatchRunner:
        if not self.xray_binary.is_file():
            raise FileNotFoundError(f"Xray core binary not found: {self.xray_binary}")
        if not os.access(self.xray_binary, os.X_OK):
            raise PermissionError(
                f"Xray core binary is not executable: {self.xray_binary}. "
                f"Run 'chmod +x \"{self.xray_binary}\"' or ensure the filesystem allows execution."
            )

        cmd = [str(self.xray_binary), "run", "-c", "stdin:"]

        kwargs: dict[str, Any] = {
            "stdin": asyncio.subprocess.PIPE,
            "stdout": asyncio.subprocess.PIPE,
            "stderr": asyncio.subprocess.STDOUT,
            "start_new_session": True,
        }

        try:
            self.process = await asyncio.create_subprocess_exec(*cmd, **kwargs)
            self._drain_task = asyncio.create_task(self._drain_output())
        except Exception as err:
            raise RuntimeError(f"Failed to launch Xray process ({cmd}): {err}") from err

        if self.process.stdin is None:
            await self._terminate()
            raise RuntimeError("Subprocess launched without open stdin pipe.")

        # Zero-disk: Pipe entire configuration JSON into stdin and close the stream
        try:
            config_bytes = json.dumps(self.config_dict, ensure_ascii=False).encode("utf-8")
            self.process.stdin.write(config_bytes)
            await self.process.stdin.drain()
            self.process.stdin.close()
            if hasattr(self.process.stdin, "wait_closed"):
                try:
                    await self.process.stdin.wait_closed()
                except Exception:
                    pass
        except Exception as err:
            await self._terminate()
            raise RuntimeError(f"Failed to inject config into Xray stdin: {err}") from err

        # Verify readiness by polling the first allocated SOCKS port
        ports = list(self.port_map.values())
        if ports:
            first_port = ports[0]
            start_time = time.perf_counter()
            ready = False

            try:
                while (time.perf_counter() - start_time) < self.startup_timeout_sec:
                    if self.process.returncode is not None:
                        await asyncio.sleep(0.05)
                        recent_logs = "\n".join(self._output_lines)
                        log_suffix = f"\n[Xray Output]:\n{recent_logs}" if recent_logs else ""
                        raise RuntimeError(
                            f"Xray exited prematurely with return code {self.process.returncode}.{log_suffix}"
                        )

                    try:
                        _, writer = await asyncio.wait_for(
                            asyncio.open_connection("127.0.0.1", first_port),
                            timeout=0.2,
                        )
                        writer.close()
                        await writer.wait_closed()
                        ready = True
                        break
                    except (OSError, asyncio.TimeoutError):
                        await asyncio.sleep(0.05)

                if not ready:
                    raise TimeoutError(
                        f"Timed out after {self.startup_timeout_sec}s waiting for Xray port {first_port}."
                    )
            except BaseException:
                await self._terminate()
                raise

        return self

    async def __aexit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        await self._terminate()

    async def _terminate(self) -> None:
        """Safely terminate and reap the Xray subprocess and its process group."""
        if self._drain_task and not self._drain_task.done():
            self._drain_task.cancel()
            try:
                await self._drain_task
            except (asyncio.CancelledError, Exception):
                pass
        self._drain_task = None

        if self.process is None:
            return

        if self.process.returncode is None:
            try:
                self.process.terminate()
                await asyncio.wait_for(self.process.wait(), timeout=1.5)
            except (asyncio.TimeoutError, ProcessLookupError, asyncio.CancelledError):
                try:
                    try:
                        os.killpg(os.getpgid(self.process.pid), signal.SIGKILL)
                    except Exception:
                        self.process.kill()
                    await asyncio.shield(self.process.wait())
                except Exception:
                    pass

        self.process = None

    def get_proxy_url(self, node_id: str) -> str:
        """Return the local SOCKS5 proxy URL for the given node_id."""
        port = self.port_map.get(node_id)
        if port is None:
            raise KeyError(f"Node ID '{node_id}' is not mapped to any port in this batch.")
        return f"socks5://127.0.0.1:{port}"
