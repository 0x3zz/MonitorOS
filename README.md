# MonitorOS

A lightweight Python system and process security monitor built with `psutil`. It tracks CPU, memory, and disk usage while scanning running processes for suspicious names, executable paths, and resource spikes, with optional runtime config reloading and policy-based process termination.

## Features

- **System Resource Monitoring:** Displays live CPU, memory, and disk usage.
- **Process Risk Scoring:** Flags processes based on CPU/memory thresholds, suspicious name patterns, and suspicious executable paths.
- **Hot-Reloadable Config:** Automatically reloads `config.json` during runtime when `AUTO_RELOAD_CONFIG` is enabled.
- **Configurable Termination Policies:** Supports manual PID termination (`MANUAL_TERMINATE_PIDS`) and optional automatic termination (`AUTO_TERMINATE` on `WARN` or `SEVERE`).
- **Persistent Logging:** Logs events and alerts to `security_monitor.log`.

## Project Structure

```text
MonitorOS/
├── main.py                  # Application entry point
├── config.json              # Runtime configuration
├── requirements.txt         # Python dependencies
├── core/
│   ├── monitor.py           # Main monitoring loop and termination logic
│   └── scanner.py           # Process scanner and risk scoring
└── utils/
    ├── config_manager.py    # JSON config loader with defaults
    └── logger.py            # File/console logger setup
```

## Installation

1. Clone the repository:
   ```bash
   git clone https://github.com/0x3zz/MonitorOS
   cd MonitorOS
   ```

2. (Recommended) Create and activate a virtual environment:
   ```bash
   python -m venv .venv
   # Windows
   .venv\Scripts\activate
   # Linux/macOS
   source .venv/bin/activate
   ```

3. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```

## Usage

Run the monitor:

```bash
python main.py
```

Press `Ctrl+C` to stop.

> **Note:** On Windows or Linux, inspecting or terminating elevated/system processes may require Administrator or `sudo` privileges.

## Configuration (`config.json`)

| Key | Description | Default |
| --- | --- | --- |
| `LOG_FILE` | Path to the log file | `"security_monitor.log"` |
| `SCAN_INTERVAL` | Seconds between scans (minimum `1`) | `5` |
| `SCAN_LIMIT` | Max flagged processes returned per scan | `15` |
| `SILENT_MODE` | Disable console output and log to file only | `false` |
| `AUTO_RELOAD_CONFIG` | Reload `config.json` automatically on change | `true` |
| `AUTO_TERMINATE` | Automatically terminate flagged processes | `false` |
| `TERMINATE_ON` | Trigger level for auto-termination (`"WARN"` or `"SEVERE"`) | `"SEVERE"` |
| `CPU_THRESHOLD_WARN` | CPU % warning threshold | `50` |
| `CPU_THRESHOLD_SEVERE` | CPU % severe threshold | `80` |
| `MEM_THRESHOLD_WARN` | Memory % warning threshold | `50` |
| `MEM_THRESHOLD_SEVERE` | Memory % severe threshold | `80` |
| `WHITELIST` | Process names to ignore | `["system idle process", "system"]` |
| `SUSPICIOUS_NAMES` | Name tokens to flag | `["miner", "keylogger", "rat", "hacktool", "backdoor", "botnet"]` |
| `SUSPICIOUS_PATHS` | Executable path segments to flag | `["temp", "appdata\\roaming", "/tmp", "/var/tmp"]` |
| `MANUAL_TERMINATE_PIDS` | List of PIDs to terminate manually | `[]` |
