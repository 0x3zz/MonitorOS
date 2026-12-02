# core/monitor.py
import os
import time
import platform
import psutil
from datetime import datetime
from utils.config_manager import ConfigManager
from utils.logger import setup_logger
from core.scanner import ProcessScanner


class SecurityMonitor:
    def __init__(self, config_file='config.json'):
        self.os_type = platform.system()
        self.cfg_mgr = ConfigManager(config_file)
        self.config = self.cfg_mgr.load_config()
        self.log_file = self.config.get("LOG_FILE", "security_monitor.log")
        self.logger = setup_logger(self.log_file, console=False)
        self.scanner = ProcessScanner(self.config, self.logger)
        self._apply_runtime_settings()
        self._handled_manual_pids = set()
        self.logger.info("Security Monitor initialized on %s", self.os_type)

        if not self.silent:
            print("=" * 60)
            print("🛡️  MonitorOS (SILENT_MODE=False)")
            print("=" * 60)

    def _apply_runtime_settings(self):
        self.scan_interval = max(1, int(self.config.get("SCAN_INTERVAL", 5)))
        self.silent = bool(self.config.get("SILENT_MODE", False))
        self.auto_reload = bool(self.config.get("AUTO_RELOAD_CONFIG", True))
        self.limit = max(1, int(self.config.get("SCAN_LIMIT", 15)))
        self.auto_terminate = bool(self.config.get("AUTO_TERMINATE", False))
        self.terminate_on = str(self.config.get("TERMINATE_ON", "SEVERE")).upper()

    # -------------------------------------------------------------
    # Utility functions
    # -------------------------------------------------------------

    def clear_screen(self):
        if not self.silent:
            os.system('cls' if self.os_type == 'Windows' else 'clear')

    def get_system_stats(self):
        cpu = psutil.cpu_percent(interval=1)
        mem = psutil.virtual_memory().percent
        disk_target = (os.environ.get('SystemDrive', 'C:') + '\\') if self.os_type == 'Windows' else '/'
        disk = psutil.disk_usage(disk_target).percent
        return cpu, mem, disk

    def terminate_process(self, pid, name, reason="Manual"):
        """Gracefully terminate a process by PID."""
        try:
            proc = psutil.Process(pid)
            proc.terminate()
            self.logger.warning(f"[TERMINATED] {name} (PID={pid}) due to {reason}")
        except psutil.NoSuchProcess:
            self.logger.warning(f"[TERMINATE FAILED] PID {pid} not found.")
        except psutil.AccessDenied:
            self.logger.error(f"[TERMINATE FAILED] Access denied for PID {pid} ({name}).")
        except Exception as e:
            self.logger.error(f"[TERMINATE ERROR] {e}")

    # -------------------------------------------------------------
    # Config reload and manual termination
    # -------------------------------------------------------------

    def reload_config_if_needed(self):
        if self.auto_reload:
            new_cfg = self.cfg_mgr.load_config()
            if new_cfg != self.config:
                self.config = new_cfg
                new_log_file = self.config.get("LOG_FILE", "security_monitor.log")
                if new_log_file != self.log_file:
                    self.log_file = new_log_file
                    self.logger = setup_logger(self.log_file, console=False)
                self.scanner = ProcessScanner(self.config, self.logger)
                self._apply_runtime_settings()
                current_manual = set(self.config.get("MANUAL_TERMINATE_PIDS", []))
                self._handled_manual_pids &= current_manual
                self.logger.info("Config reloaded during runtime")

    def handle_manual_terminations(self):
        """Kill PIDs listed in config['MANUAL_TERMINATE_PIDS'] once per entry."""
        manual_pids = self.config.get("MANUAL_TERMINATE_PIDS", [])
        for pid in manual_pids:
            if pid not in self._handled_manual_pids:
                self.terminate_process(pid, f"Manual PID {pid}", reason="Manual request")
                self._handled_manual_pids.add(pid)

    # -------------------------------------------------------------
    # Core monitoring loop
    # -------------------------------------------------------------

    def monitor(self):
        try:
            current_pid = os.getpid()

            while True:
                self.reload_config_if_needed()
                self.handle_manual_terminations()

                cpu, mem, disk = self.get_system_stats()
                suspicious = self.scanner.scan_processes(limit=self.limit, exclude_pid=current_pid)

                if not self.silent:
                    self.clear_screen()
                    print(f"{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
                    print(f"CPU: {cpu:.1f}% | MEM: {mem:.1f}% | DISK: {disk:.1f}%")
                    print(f"Suspicious found: {len(suspicious)}")
                    print("-" * 60)

                for s in suspicious:
                    msg = f"Suspicious: {s}"
                    self.logger.warning(msg)
                    if not self.silent:
                        print(msg)

                    # Automatic termination logic
                    if self.auto_terminate:
                        reasons = s.get("reasons", [])
                        severe = any("SEVERE" in r for r in reasons)
                        warn = any("WARN" in r for r in reasons)
                        if (self.terminate_on == "SEVERE" and severe) or \
                           (self.terminate_on == "WARN" and (warn or severe)):
                            self.terminate_process(s["pid"], s["name"], reason="Auto policy")

                time.sleep(max(0, self.scan_interval - 1))

        except KeyboardInterrupt:
            self.logger.info("Monitor stopped by user.")
            if not self.silent:
                print("\nMonitor stopped.")

