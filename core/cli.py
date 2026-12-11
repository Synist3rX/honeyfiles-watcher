# core/cli.py
import argparse
import signal
from typing import Optional

from core.decoy import DecoyManager
from core.monitor import HoneyfileMonitor


def parse_args(argv: Optional[list[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Gestor de honeyfiles con auditd")
    parser.add_argument("--decoy", default="/srv/decoys/db_credentials.env", help="Ruta del archivo señuelo")
    parser.add_argument("--key", default="honeyfile_alert", help="Clave (-k) configurada en auditd")
    parser.add_argument("--alert-log", default="/var/log/honeyfile_alerts.log", help="Archivo de salida de alertas")
    parser.add_argument("--state-file", default="/var/lib/honeyfile_monitor_state.json", help="Archivo JSON para persistir estado y señuelos")
    parser.add_argument("--rule-file", default="/etc/audit/rules.d/99-honeyfile.rules", help="Archivo de regla de auditd")
    parser.add_argument("--start", default="today", help="Punto inicial de muestreo (p. ej. today, boot, this-week, now o recent)")
    parser.add_argument("--interval", type=float, default=2.0, help="Intervalo de sondeo en segundos para el modo en vivo")
    parser.add_argument("--max-alerts", type=int, default=None, help="Freno por cantidad: detiene tras N alertas nuevas")
    parser.add_argument("--max-runtime", type=float, default=None, help="Freno por tiempo: detiene tras N segundos")
    parser.add_argument("--stop-file", default=None, help="Freno externo: detiene si existe este archivo")
    parser.add_argument("--cleanup", action="store_true", help="Elimina el honeyfile indicado o los gestionados")
    parser.add_argument("--all-managed", action="store_true", help="Con --cleanup, elimina todos los señuelos registrados en managed_decoys")
    parser.add_argument("--purge-state", action="store_true", help="Borra también el archivo de estado al limpiar")
    parser.add_argument("--disable-rule", action="store_true", help="Elimina la regla de auditd y recarga al limpiar")
    parser.add_argument("--reactivate", action="store_true", help="Recrea el honeyfile y restaura la regla de auditd")
    parser.add_argument("--create-only", action="store_true", help="Solo crea el señuelo y sale sin iniciar el monitoreo")
    parser.add_argument("--overwrite", action="store_true", help="Sobrescribe el señuelo si ya existe")
    return parser.parse_args(argv)


def run_cli(argv: Optional[list[str]] = None) -> int:
    args = parse_args(argv)
    decoy_mgr = DecoyManager(
        decoy_path=args.decoy,
        audit_key=args.key,
        state_file=args.state_file,
        audit_rule_file=args.rule_file,
    )
    monitor = HoneyfileMonitor(
        decoy_manager=decoy_mgr,
        alert_log=args.alert_log,
    )

    if args.cleanup:
        result = decoy_mgr.cleanup_decoy(
            purge_state=args.purge_state,
            disable_audit_rule=args.disable_rule,
            all_managed=args.all_managed,
        )
        print(f"Limpieza completada: {result}", flush=True)
        return 0

    if args.reactivate:
        path = decoy_mgr.reactivate(overwrite=True, reset_state=args.purge_state)
        print(f"Honeyfile reactivado en: {path}", flush=True)
        if args.create_only:
            return 0

    def _handle_stop_signal(signum: int, _frame: object) -> None:
        print(f"\nRecibida señal {signum}, deteniendo detección de forma limpia...", flush=True)
        monitor.request_stop()

    signal.signal(signal.SIGINT, _handle_stop_signal)
    signal.signal(signal.SIGTERM, _handle_stop_signal)

    decoy_mgr.create_decoy(overwrite=args.overwrite)
    if not args.create_only:
        monitor.read_alerts(
            poll_interval=args.interval,
            start=args.start,
            max_alerts=args.max_alerts,
            max_runtime=args.max_runtime,
            stop_file=args.stop_file,
        )
    return 0


def main() -> None:
    raise SystemExit(run_cli())
