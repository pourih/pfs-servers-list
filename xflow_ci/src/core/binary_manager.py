"""Linux/CI binary manager for Xray-core with release caching and GitHub API token support."""
from __future__ import annotations

import io
import logging
import os
import platform
import shutil
import stat
import time
import zipfile
from pathlib import Path
from typing import Any, Callable
import httpx

logger = logging.getLogger(__name__)


class BinaryManager:
    """Manages discovery, verification, and automated downloading of the Linux Xray core binary."""

    def __init__(self, bin_dir: Path | str = "bin") -> None:
        self.bin_dir = Path(bin_dir)
        self.bin_dir.mkdir(parents=True, exist_ok=True)
        self.system = platform.system()
        self.machine = platform.machine().lower()

    @property
    def binary_name(self) -> str:
        """Return the executable name."""
        return "xray"

    def is_executable(self, path: Path) -> bool:
        """Verify whether a given file path exists and has executable permissions."""
        return path.is_file() and os.access(path, os.X_OK)

    def _ensure_posix_executable(self, path: Path) -> None:
        """Restore +x permissions on POSIX if stripped during cache restore."""
        if not path.is_file() or os.access(path, os.X_OK):
            return
        try:
            st = os.stat(path)
            os.chmod(path, st.st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)
        except OSError as err:
            raise PermissionError(
                f"Xray binary at '{path}' is not executable and chmod +x failed: {err}"
            ) from err
        if not os.access(path, os.X_OK):
            raise PermissionError(
                f"Xray binary at '{path}' is still not executable after chmod +x (filesystem may be mounted noexec)."
            )

    def get_binary_path(self) -> Path | None:
        """Check for existing executable in bin_dir, then in system PATH."""
        local_bin = self.bin_dir / self.binary_name
        if local_bin.is_file():
            self._ensure_posix_executable(local_bin)
            if self.is_executable(local_bin):
                return local_bin.resolve()

        path_lookup = shutil.which(self.binary_name)
        if path_lookup:
            sys_path = Path(path_lookup).resolve()
            if self.is_executable(sys_path):
                return sys_path

        return None

    def get_asset_name(self) -> str:
        """Map Linux CPU architecture to official Xray-core GitHub release zip assets."""
        mach = self.machine
        if "arm64" in mach or "aarch64" in mach or "armv8" in mach:
            arch = "arm64-v8a"
        elif "armv7" in mach or "arm" in mach:
            arch = "arm32-v7a"
        elif "64" in mach or "amd64" in mach or "x86_64" in mach:
            arch = "64"
        elif "86" in mach or "32" in mach:
            arch = "32"
        else:
            arch = "64"
        return f"Xray-linux-{arch}.zip"

    def _build_github_headers(self, include_auth: bool = False) -> dict[str, str]:
        headers = {"User-Agent": "xflow-ci-downloader"}
        if include_auth:
            token = os.getenv("XFLOW_GH_RELEASE_TOKEN") or os.getenv("GITHUB_TOKEN") or ""
            if token.strip():
                headers["Authorization"] = f"Bearer {token.strip()}"
        return headers

    def download_binary(
        self,
        status_callback: Callable[[str, str, dict[str, Any]], None] | None = None,
    ) -> Path:
        """Download matching Xray release zip from GitHub with retry and optional token auth."""
        asset_name = self.get_asset_name()
        direct_url = f"https://github.com/XTLS/Xray-core/releases/latest/download/{asset_name}"
        api_url = "https://api.github.com/repos/XTLS/Xray-core/releases/latest"

        logger.info("Attempting download for %s (%s)", asset_name, direct_url)
        if status_callback:
            status_callback(
                "downloading",
                f"Downloading {asset_name}",
                {"asset_name": asset_name, "source_url": direct_url},
            )

        zip_bytes: bytes | None = None
        last_err: Exception | None = None

        try:
            for attempt in range(3):
                try:
                    with httpx.Client(
                        follow_redirects=True,
                        timeout=60.0,
                        headers=self._build_github_headers(include_auth=False),
                    ) as client:
                        resp = client.get(direct_url)
                        if resp.status_code == 200:
                            zip_bytes = resp.content
                            break

                        api_resp = client.get(
                            api_url,
                            headers=self._build_github_headers(include_auth=True),
                        )
                        if api_resp.status_code in (403, 429) and attempt < 2:
                            retry_after = float(api_resp.headers.get("Retry-After", "2") or 2)
                            time.sleep(min(5.0, max(1.0, retry_after)))
                            continue
                        api_resp.raise_for_status()
                        release_data = api_resp.json()
                        for asset in release_data.get("assets", []):
                            if asset.get("name") == asset_name:
                                download_url = asset.get("browser_download_url")
                                asset_resp = client.get(download_url)
                                asset_resp.raise_for_status()
                                zip_bytes = asset_resp.content
                                break
                        if zip_bytes:
                            break
                except Exception as err:
                    last_err = err
                    if attempt < 2:
                        time.sleep(1.5 * (attempt + 1))

            if not zip_bytes:
                raise RuntimeError(
                    f"Could not locate or download asset {asset_name} from GitHub"
                    + (f": {last_err}" if last_err else ".")
                )

            with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
                target_names = {self.binary_name.lower()}
                optional_assets = {"geoip.dat", "geosite.dat"}

                for zip_info in zf.infolist():
                    base_name = Path(zip_info.filename).name
                    lower_name = base_name.lower()
                    if lower_name in target_names:
                        out_path = self.bin_dir / self.binary_name
                        with zf.open(zip_info) as source, open(out_path, "wb") as target:
                            shutil.copyfileobj(source, target)
                    elif lower_name in optional_assets and not (self.bin_dir / base_name).is_file():
                        out_path = self.bin_dir / base_name
                        with zf.open(zip_info) as source, open(out_path, "wb") as target:
                            shutil.copyfileobj(source, target)

            dest_binary = self.bin_dir / self.binary_name
            if not dest_binary.is_file():
                raise FileNotFoundError(f"Extracted {asset_name} but {self.binary_name} was not found.")

            self._ensure_posix_executable(dest_binary)
            resolved_dest = dest_binary.resolve()
            logger.info("Xray binary installed successfully at %s", resolved_dest)
            if status_callback:
                status_callback(
                    "installed",
                    f"Installed {self.binary_name}",
                    {"binary_path": str(resolved_dest), "asset_name": asset_name},
                )
            return resolved_dest

        except Exception as err:
            if status_callback:
                status_callback(
                    "error",
                    f"Failed to acquire Xray core binary: {err}",
                    {"asset_name": asset_name, "source_url": direct_url, "error": str(err)},
                )
            raise RuntimeError(f"Failed to acquire Xray core binary: {err}") from err

    def ensure_binary(
        self,
        status_callback: Callable[[str, str, dict[str, Any]], None] | None = None,
    ) -> Path:
        """Guarantee an executable Xray binary is available, downloading if required."""
        existing = self.get_binary_path()
        if existing:
            if status_callback:
                status_callback(
                    "found",
                    f"Located {existing.name}",
                    {"binary_path": str(existing)},
                )
            return existing
        return self.download_binary(status_callback=status_callback)
