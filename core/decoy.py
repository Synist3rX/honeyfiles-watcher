import json
import os
import shutil
import subprocess
from collections import deque
from pathlib import Path
from typing import Optional

DEFAULT_CONTENT = (
    "DB_HOST=10.20.30.40\n"
    "DB_USER=honey_svc_readonly\n"
    "DB_PASS=FAKE_HoneyToken_994812_NotReal\n"
)


def normalize_path(path: str | Path) -> str:
    """Normaliza una ruta de forma consistente sin exigir que exista en disco."""
    return os.path.normcase(os.path.abspath(os.path.normpath(str(path))))


class DecoyManager:
    """Administra archivos señuelo, estado persistente y reglas de auditd."""

    def __init__(
        self,
        decoy_path: str = "/srv/decoys/db_credentials.env",
        audit_key: str = "honeyfile_alert",
        state_file: Optional[str] = "/var/lib/honeyfile_monitor_state.json",
        audit_rule_file: Optional[str] = "/etc/audit/rules.d/99-honeyfile.rules",
        max_seen: int = 5000,
    ) -> None:
        self.decoy_path = Path(normalize_path(decoy_path))
        self.audit_key = audit_key
        self.state_file = Path(normalize_path(state_file)) if state_file else None
        self.audit_rule_file = (
            Path(normalize_path(audit_rule_file)) if audit_rule_file else None
        )
        self.max_seen = max_seen
        self._seen_order: deque[str] = deque(maxlen=max_seen)
        self._seen_set: set[str] = set()
        self._managed_decoys: set[str] = set()
        self._dirty: bool = False
        self._load_state()

    @property
    def managed_decoys(self) -> list[str]:
        """Devuelve la lista ordenada de rutas de señuelos registradas."""
        return sorted(self._managed_decoys)

    def clear_memory_state(self) -> None:
        """Limpia eventos vistos y señuelos registrados en memoria."""
        self._seen_order.clear()
        self._seen_set.clear()
        self._managed_decoys.clear()
        self._dirty = True

    def _load_state(self) -> None:
        """Carga eventos previamente vistos y rutas de señuelos gestionados."""
        if not self.state_file or not self.state_file.exists():
            return
        try:
            data = json.loads(self.state_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return

        for item in data.get("seen", [])[-self.max_seen :]:
            self.remember_event(item, mark_dirty=False)

        for item in data.get("managed_decoys", []):
            if isinstance(item, str) and item.strip():
                self._managed_decoys.add(normalize_path(item))

        self._dirty = False

    def save_state(self, force: bool = False) -> None:
        """Persiste en disco el estado si hubo cambios o si se fuerza."""
        if not self.state_file or (not self._dirty and not force):
            return
        self.state_file.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "seen": list(self._seen_order),
            "managed_decoys": sorted(self._managed_decoys),
        }
        self.state_file.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        self._dirty = False

    def remember_event(self, entry: str, mark_dirty: bool = True) -> bool:
        """Registra un evento si no se había visto; devuelve True si es nuevo."""
        if entry in self._seen_set:
            return False
        if len(self._seen_order) == self._seen_order.maxlen:
            oldest = self._seen_order.popleft()
            self._seen_set.discard(oldest)
        self._seen_order.append(entry)
        self._seen_set.add(entry)
        if mark_dirty:
            self._dirty = True
        return True

def apply_audit_rule(self, enabled: bool) -> None:
    """Crea o elimina el archivo de regla de auditd y recarga reglas si existen."""
    if not self.audit_rule_file:
        return

    if enabled:
        self.audit_rule_file.parent.mkdir(parents=True, exist_ok=True)
        rule = f"-w {self.decoy_path} -p rwxa -k {self.audit_key}\n"
        self.audit_rule_file.write_text(rule, encoding="utf-8")
    elif self.audit_rule_file.exists():
        self.audit_rule_file.unlink()

    augenrules_bin = shutil.which("augenrules")
    systemctl_bin = shutil.which("systemctl")
    if augenrules_bin and systemctl_bin:
        subprocess.run([augenrules_bin, "--load"], check=False, capture_output=True, text=True)
        subprocess.run([systemctl_bin, "restart", "auditd"], check=False, capture_output=True, text=True)

    def create_decoy(
        self,
        content: Optional[str] = None,
        mode: int = 0o644,
        overwrite: bool = False,
        enable_audit_rule: bool = False,
        persist_now: bool = True,
    ) -> Path:
        """Crea el archivo señuelo (si no existe o overwrite=True) y lo registra."""
        if not self.decoy_path.exists() or overwrite:
            self.decoy_path.parent.mkdir(parents=True, exist_ok=True)
            payload = content if content is not None else DEFAULT_CONTENT
            self.decoy_path.write_text(payload, encoding="utf-8")
            os.chmod(self.decoy_path, mode)

        norm_target = normalize_path(self.decoy_path)
        if norm_target not in self._managed_decoys:
            self._managed_decoys.add(norm_target)
            self._dirty = True

        if enable_audit_rule:
            self.apply_audit_rule(enabled=True)

        self.save_state(force=persist_now)
        return self.decoy_path

    def _delete_single_target(
        self,
        target: Path,
        remove_empty_parent: bool = False,
    ) -> tuple[bool, bool]:
        """Elimina un archivo señuelo concreto y opcionalmente su carpeta vacía."""
        deleted_file = False
        deleted_parent = False

        if target.exists() or target.is_symlink():
            target.unlink()
            deleted_file = True

        if remove_empty_parent and target.parent.exists():
            try:
                target.parent.rmdir()
                deleted_parent = True
            except OSError:
                pass

        return deleted_file, deleted_parent

    def cleanup_decoy(
        self,
        purge_state: bool = False,
        disable_audit_rule: bool = False,
        remove_empty_parent: bool = False,
        all_managed: bool = False,
    ) -> dict[str, object]:
        """Elimina el señuelo actual o todos los registrados en `managed_decoys`."""
        targets = (
            [Path(p) for p in sorted(self._managed_decoys)]
            if all_managed
            else [self.decoy_path]
        )

        removed_files: list[str] = []
        removed_parents: list[str] = []

        for target in targets:
            norm_t = normalize_path(target)
            deleted_file, deleted_parent = self._delete_single_target(
                Path(norm_t),
                remove_empty_parent=remove_empty_parent,
            )
            if deleted_file:
                removed_files.append(norm_t)
            if deleted_parent:
                removed_parents.append(normalize_path(target.parent))
            if norm_t in self._managed_decoys:
                self._managed_decoys.discard(norm_t)
                self._dirty = True

        state_deleted = False
        if purge_state:
            self.clear_memory_state()
            if self.state_file and self.state_file.exists():
                self.state_file.unlink()
                state_deleted = True
            self._dirty = False
        else:
            self.save_state()

        rule_removed = False
        if disable_audit_rule and self.audit_rule_file and self.audit_rule_file.exists():
            self.apply_audit_rule(enabled=False)
            rule_removed = True

        return {
            "removed_decoys": removed_files,
            "removed_parent_dirs": removed_parents,
            "remaining_managed": self.managed_decoys,
            "state_purged": state_deleted,
            "audit_rule_removed": rule_removed,
        }

    def reactivate(
        self,
        content: Optional[str] = None,
        mode: int = 0o644,
        overwrite: bool = True,
        reset_state: bool = False,
    ) -> Path:
        """Recrea el señuelo, restaura la regla de auditd y lo registra."""
        if reset_state:
            self.clear_memory_state()
            if self.state_file and self.state_file.exists():
                self.state_file.unlink()

        return self.create_decoy(
            content=content,
            mode=mode,
            overwrite=overwrite,
            enable_audit_rule=True,
            persist_now=True,
        )
