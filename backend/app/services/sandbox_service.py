"""
SandboxService — Gestiona entornos de ejecucion efimeros y aislados.
Cada sandbox es un directorio temporal con acceso restringido,
sin hooks de git y con un entorno de variables de entorno controlado.
"""

from __future__ import annotations

import asyncio
import os
import shutil
import tempfile
import time
from pathlib import Path
from typing import Optional

import structlog

from app.config import settings


class SandboxService:
    """Crea, gestiona y destruye sandboxes de ejecucion aislados."""

    def __init__(self) -> None:
        self.temp_base: str = getattr(
            settings, "TEMP_REPOS_PATH", "/tmp/secureguard/repos"
        )
        os.makedirs(self.temp_base, exist_ok=True)
        self.logger = structlog.get_logger(service="sandbox")

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    async def create_sandbox(self, scan_id: str) -> dict:
        """
        Crea un directorio temporal aislado para el scan indicado.
        Retorna metadata del sandbox creado.
        """
        prefix = f"sg_{scan_id[:8]}_"
        path = tempfile.mkdtemp(prefix=prefix, dir=self.temp_base)
        sandbox_id = os.path.basename(path)

        self.logger.info(
            "sandbox_created",
            sandbox_id=sandbox_id,
            path=path,
            scan_id=scan_id,
        )

        return {
            "sandbox_id": sandbox_id,
            "path": path,
            "scan_id": scan_id,
        }

    async def cleanup_sandbox(self, sandbox_path: str) -> None:
        """Elimina el sandbox y todos su contenido."""
        shutil.rmtree(sandbox_path, ignore_errors=True)
        self.logger.info("sandbox_cleaned", path=sandbox_path)

    async def cleanup_old_sandboxes(self, max_age_hours: int = 24) -> int:
        """
        Elimina sandboxes cuyo mtime sea mayor que max_age_hours.
        Protege contra leaks de sandboxes si falla el cleanup normal.
        Retorna el numero de sandboxes eliminados.
        """
        cutoff = time.time() - (max_age_hours * 3600)
        removed = 0

        base = Path(self.temp_base)
        if not base.exists():
            return 0

        for entry in base.iterdir():
            if not entry.is_dir():
                continue
            try:
                mtime = entry.stat().st_mtime
                if mtime < cutoff:
                    shutil.rmtree(str(entry), ignore_errors=True)
                    self.logger.info(
                        "sandbox_expired_removed",
                        path=str(entry),
                        age_hours=round((time.time() - mtime) / 3600, 1),
                    )
                    removed += 1
            except OSError as exc:
                self.logger.warning(
                    "sandbox_cleanup_error", path=str(entry), error=str(exc)
                )

        return removed

    # ------------------------------------------------------------------
    # Command execution
    # ------------------------------------------------------------------

    async def run_command(
        self,
        command: list,
        cwd: str,
        timeout: int = 300,
        env_extra: dict = None,
    ) -> dict:
        """
        Ejecuta un comando en el directorio indicado con un entorno controlado.
        NO usa shell=True para prevenir injection.
        """
        # Entorno minimo — solo variables seguras
        safe_env: dict = {
            k: os.environ[k]
            for k in ("PATH", "HOME", "TMPDIR", "LANG")
            if k in os.environ
        }
        if env_extra:
            safe_env.update(env_extra)

        try:
            proc = await asyncio.create_subprocess_exec(
                *command,
                cwd=cwd,
                env=safe_env,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )

            stdout_bytes, stderr_bytes = await asyncio.wait_for(
                proc.communicate(), timeout=timeout
            )

            return {
                "stdout": stdout_bytes.decode("utf-8", errors="replace"),
                "stderr": stderr_bytes.decode("utf-8", errors="replace"),
                "exit_code": proc.returncode,
                "timed_out": False,
            }

        except asyncio.TimeoutError:
            self.logger.warning(
                "command_timeout",
                command=command[0] if command else "",
                timeout=timeout,
            )
            try:
                proc.kill()
            except Exception:
                pass
            return {
                "stdout": "",
                "stderr": "Timeout",
                "exit_code": -1,
                "timed_out": True,
            }

    # ------------------------------------------------------------------
    # Repository cloning
    # ------------------------------------------------------------------

    async def clone_repo_isolated(
        self, authenticated_url: str, dest_path: str, branch: str
    ) -> bool:
        """
        Clona un repositorio con profundidad 1 en el sandbox.
        Elimina hooks de git tras clonar para evitar ejecucion de codigo malicioso.
        """
        cmd = [
            "git",
            "clone",
            "--depth", "1",
            "--branch", branch,
            "--single-branch",
            authenticated_url,
            dest_path,
        ]

        result = await self.run_command(
            command=cmd,
            cwd=self.temp_base,
            timeout=300,
            env_extra={"GIT_TERMINAL_PROMPT": "0"},
        )

        if result["exit_code"] != 0:
            self.logger.error(
                "clone_failed",
                branch=branch,
                exit_code=result["exit_code"],
                stderr=result["stderr"][:500],
            )
            return False

        # Eliminar hooks maliciosos antes de cualquier otra operacion
        self._strip_git_hooks(dest_path)
        self.logger.info("repo_cloned_isolated", branch=branch, dest=dest_path)
        return True

    def _strip_git_hooks(self, repo_path: str) -> None:
        """
        Elimina todos los hooks de git que no sean archivos .sample.
        SEGURIDAD: previene ejecucion de hooks maliciosos en repos comprometidos.
        """
        hooks_dir = os.path.join(repo_path, ".git", "hooks")
        if not os.path.isdir(hooks_dir):
            return

        for entry in os.listdir(hooks_dir):
            if not entry.endswith(".sample"):
                hook_path = os.path.join(hooks_dir, entry)
                try:
                    os.remove(hook_path)
                    self.logger.debug("git_hook_removed", hook=entry, repo=repo_path)
                except OSError as exc:
                    self.logger.warning(
                        "git_hook_remove_failed",
                        hook=entry,
                        error=str(exc),
                    )

    # ------------------------------------------------------------------
    # Observability
    # ------------------------------------------------------------------

    def get_disk_usage(self) -> dict:
        """Calcula el espacio total en disco ocupado por los sandboxes activos."""
        base = Path(self.temp_base)
        total_bytes = 0
        sandbox_count = 0

        if base.exists():
            for entry in base.iterdir():
                if entry.is_dir():
                    sandbox_count += 1
                    for f in entry.rglob("*"):
                        try:
                            if f.is_file():
                                total_bytes += f.stat().st_size
                        except OSError:
                            pass

        return {
            "path": self.temp_base,
            "used_bytes": total_bytes,
            "sandbox_count": sandbox_count,
        }
