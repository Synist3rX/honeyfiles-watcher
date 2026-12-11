import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Optional

from core.decoy import DecoyManager, normalize_path


class HoneyfileMonitor:
    """Consulta eventos de auditd, aplica frenos y emite alertas sobre un señuelo."""

    def __init__(
        self,
        decoy_manager: DecoyManager,
        alert_log: str = "/var/log/honeyfile_alerts.log",
    ) -> None:
        self.decoy = decoy_manager
        self.alert_log = Path(normalize_path(alert_log))
        self._stop_requested: bool = False

    def request_stop(self) -> None:
        """Activa el freno suave para detener el bucle en el siguiente corte."""
        self._stop_requested = True

    def emit_alert(self, detail: str, phase: str = "live") -> str:
        """Formatea, imprime y guarda una alerta en disco."""
        ts = datetime.now(timezone.utc).isoformat()
        line = (
            f"[{ts}] ALERT mode={phase} key={self.decoy.audit_key} "
            f"file={self.decoy.decoy_path} | {detail}"
        )
        self.alert_log.parent.mkdir(parents=True, exist_ok=True)
        with self.alert_log.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")
        print(line, flush=True)
        return line

    def query_audit_lines(self, start: str = "recent") -> Iterable[str]:
        """Ejecuta ausearch y devuelve las líneas relevantes del evento."""
        result = subprocess.run(
            ["ausearch", "-k", self.decoy.audit_key, "--start", start, "-i"],
            capture_output=True,
            text=True,
            check=False,
        )
        if result.returncode not in (0, 1):
            raise RuntimeError(f"Error ejecutando ausearch: {result.stderr.strip()}")
        for line in result.stdout.splitlines():
            if "comm=" in line or "name=" in line or "exe=" in line:
                yield line.strip()

    def should_stop(
        self,
        stop_path: Optional[Path],
        started_at: float,
        max_runtime: Optional[float],
        emitted_count: int,
        max_alerts: Optional[int],
    ) -> bool:
        """Evalúa si se cumplió alguna condición de freno."""
        if self._stop_requested:
            return True
        if stop_path and stop_path.exists():
            return True
        if max_runtime is not None and (time.monotonic() - started_at) >= max_runtime:
            return True
        if max_alerts is not None and emitted_count >= max_alerts:
            return True
        return False

    def read_alerts(
        self,
        poll_interval: float = 2.0,
        start: str = "today",
        live_start: str = "recent",
        max_iterations: Optional[int] = None,
        max_alerts: Optional[int] = None,
        max_runtime: Optional[float] = None,
        stop_file: Optional[str] = None,
        save_every_events: int = 10,
    ) -> int:
        """Muestrea desde `start` y continúa en vivo aplicando los frenos."""
        if not self.decoy.decoy_path.exists():
            raise FileNotFoundError(f"El señuelo no existe: {self.decoy.decoy_path}")

        stop_path = Path(normalize_path(stop_file)) if stop_file else None
        started_at = time.monotonic()
        emitted_count = 0
        pending_save = 0
        iteration = 0
        self._stop_requested = False

        try:
            while not self.should_stop(
                stop_path, started_at, max_runtime, emitted_count, max_alerts
            ):
                current_start = start if iteration == 0 else live_start
                phase = "history" if (iteration == 0 and start != live_start) else "live"

                for line in self.query_audit_lines(start=current_start):
                    if self.decoy.remember_event(line):
                        self.emit_alert(line, phase=phase)
                        emitted_count += 1
                        pending_save += 1
                        if pending_save >= save_every_events:
                            self.decoy.save_state()
                            pending_save = 0
                        if self.should_stop(
                            stop_path, started_at, max_runtime, emitted_count, max_alerts
                        ):
                            break

                if self.should_stop(
                    stop_path, started_at, max_runtime, emitted_count, max_alerts
                ):
                    break

                iteration += 1
                if max_iterations is not None and iteration >= max_iterations:
                    break

                deadline = time.monotonic() + poll_interval
                while time.monotonic() < deadline:
                    if self.should_stop(
                        stop_path, started_at, max_runtime, emitted_count, max_alerts
                    ):
                        break
                    time.sleep(min(0.2, max(0.0, deadline - time.monotonic())))
        finally:
            self.decoy.save_state()

        return emitted_count
