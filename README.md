# honeyfiles-watcher

Herramienta de línea de comandos (CLI) en Python para desplegar, gestionar, limpiar, reactivar y monitorear archivos señuelo (**honeyfiles**) en Linux mediante **`auditd`**, con muestreo inicial configurable, seguimiento en tiempo real, deduplicación persistente y frenos de control.

---

## Características principales

- **Despliegue y gestión de señuelos (`DecoyManager`):** Creación de archivos señuelo con contenido ficticio verosímil, permisos configurables y registro automático en inventario (`managed_decoys`).
- **Muestreo histórico + tiempo real (`HoneyfileMonitor`):** Consulta inicial desde un punto configurable (`today` por defecto, `boot`, `this-week`, `now` o `recent`) seguida de vigilancia continua en vivo con deduplicación acotada en memoria y persistencia en JSON.
- **Frenos de control limpios:** Detención automática por cantidad máxima de alertas (`--max-alerts`), tiempo máximo de ejecución (`--max-runtime`), archivo centinela externo (`--stop-file`) o señales del sistema (`SIGINT` / `SIGTERM`).
- **Ciclo completo de limpieza y reactivación:** Eliminación individual o masiva de señuelos creados en rutas dinámicas (`--cleanup --all-managed`), purga opcional de estado (`--purge-state`), retirada de reglas (`--disable-rule`) y reactivación (`--reactivate`).

---

## Estructura del proyecto

```text
honeyfiles-watcher/
├── main.py                         # Punto de entrada CLI en la raíz
├── core/
│   ├── __init__.py
│   ├── decoy.py                    # Gestión de señuelos, estado JSON, limpieza y reglas auditd
│   ├── monitor.py                  # Consulta a ausearch, frenos y emisión de alertas
│   └── cli.py                      # Parseo de argumentos, señales y orquestación
└── tests/
    └── test_honeyfiles_watcher.py  # Pruebas unitarias aisladas con pytest
```

---

## Requisitos

- **Python 3.10+** (biblioteca estándar para ejecución en producción).
- **Entorno Linux (objetivo de ejecución):** `auditd` y `ausearch` instalados y activos (`sudo apt install auditd audispd-plugins` en distribuciones basadas en Debian/Ubuntu/Parrot OS).
- **Desarrollo / Pruebas:** `pytest` (`pip install pytest`).

---

## Uso rápido

### 1. Crear solo el archivo señuelo
```bash
sudo python3 main.py --create-only
```

### 2. Iniciar monitoreo (muestreo desde `today` y seguimiento en vivo)
```bash
sudo python3 main.py
```

### 3. Muestrear desde el arranque del sistema (`boot`) y ajustar intervalo
```bash
sudo python3 main.py --start boot --interval 2
```

### 4. Ejecutar con frenos de seguridad
```bash
# Detener tras 5 alertas nuevas o después de 300 segundos
sudo python3 main.py --start now --max-alerts 5 --max-runtime 300

# Detener externamente creando un archivo centinela
sudo python3 main.py --start now --stop-file /tmp/honeyfile.stop
# En otra terminal: touch /tmp/honeyfile.stop
```

### 5. Limpiar y reactivar señuelos
```bash
# Eliminar todos los señuelos registrados en rutas dinámicas, estado y regla de auditd
sudo python3 main.py --cleanup --all-managed --purge-state --disable-rule

# Reactivar el señuelo, restaurar la regla de auditd y monitorear desde cero
sudo python3 main.py --reactivate --purge-state --start now
```

---

## Parámetros CLI disponibles

| Flag | Por defecto | Descripción |
| :--- | :--- | :--- |
| `--decoy` | `/srv/decoys/db_credentials.env` | Ruta del archivo señuelo a crear o vigilar. |
| `--key` | `honeyfile_alert` | Clave (`-k`) utilizada en las reglas de `auditd`. |
| `--alert-log` | `/var/log/honeyfile_alerts.log` | Archivo donde se registran las alertas emitidas. |
| `--state-file` | `/var/lib/honeyfile_monitor_state.json` | Archivo JSON para persistir eventos vistos y rutas gestionadas. |
| `--rule-file` | `/etc/audit/rules.d/99-honeyfile.rules` | Archivo de reglas persistentes de `auditd`. |
| `--start` | `today` | Punto inicial de consulta (`today`, `boot`, `this-week`, `now`, `recent`). |
| `--interval` | `2.0` | Intervalo de sondeo en segundos para el modo en vivo. |
| `--max-alerts` | `None` | Freno por cantidad: detiene tras `N` alertas emitidas. |
| `--max-runtime` | `None` | Freno por tiempo: detiene tras `N` segundos. |
| `--stop-file` | `None` | Freno externo: detiene si aparece el archivo indicado. |
| `--create-only` | `False` | Crea el señuelo y finaliza sin entrar al bucle de monitoreo. |
| `--overwrite` | `False` | Sobrescribe el señuelo si ya existe. |
| `--cleanup` | `False` | Elimina el señuelo actual (o todos si se combina con `--all-managed`). |
| `--all-managed` | `False` | Elimina todas las rutas registradas en `managed_decoys`. |
| `--purge-state` | `False` | Elimina el archivo JSON de estado al limpiar o reiniciar. |
| `--disable-rule` | `False` | Retira el archivo de regla de `auditd` y recarga reglas. |
| `--reactivate` | `False` | Recrea el señuelo, restaura la regla de `auditd` y continúa. |

---

## Flujo de pruebas y validación

### Desarrollo y pruebas unitarias
Las pruebas utilizan `tmp_path` y `monkeypatch` para validar creación, inventario `managed_decoys`, deduplicación y frenos sin modificar rutas del sistema ni requerir `auditd`:

```
python3 -m pytest -v
```

### Validación de integración real en Linux (`auditd`)
1. Asegura que el servicio `auditd` esté activo:
   ```bash
   sudo systemctl enable --now auditd
   ```
2. Activa el señuelo y su regla en el kernel:
   ```bash
   sudo python3 main.py --reactivate --create-only
   sudo auditctl -l | grep honeyfile_alert
   ```
3. Inicia el monitor en una terminal y simula un acceso en otra:
   ```bash
   # Terminal 1
   sudo python3 main.py --start now

   # Terminal 2
   cat /srv/decoys/db_credentials.env
   ```
4. Verifica que la alerta se imprima en consola, se escriba en `/var/log/honeyfile_alerts.log` y quede registrada en `ausearch -k honeyfile_alert --start recent -i`.

---

## Notas de seguridad y buenas prácticas

- **Nunca uses credenciales reales** dentro de un honeyfile; utiliza cadenas ficticias o *canary tokens* dedicados.
- **Excluye rutas de respaldo y antivirus:** Coloca los señuelos fuera de directorios escaneados rutinariamente por herramientas legítimas para evitar falsos positivos.
- **Reenvío centralizado:** En entornos productivos, envía `/var/log/honeyfile_alerts.log` o los eventos de `auditd` hacia un SIEM (como Wazuh o Elastic) para evitar que un atacante borre rastros locales.
