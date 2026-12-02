# utils/config_manager.py
import json
import os


class ConfigManager:
    def __init__(self, config_file='config.json'):
        self.config_file = config_file

    def default(self):
        return {
            "LOG_FILE": "security_monitor.log",
            "SCAN_INTERVAL": 5,
            "SCAN_LIMIT": 15,
            "SILENT_MODE": False,
            "AUTO_RELOAD_CONFIG": True,
            "AUTO_TERMINATE": False,
            "TERMINATE_ON": "SEVERE",
            "CPU_THRESHOLD_WARN": 50,
            "CPU_THRESHOLD_SEVERE": 80,
            "MEM_THRESHOLD_WARN": 50,
            "MEM_THRESHOLD_SEVERE": 80,
            "WHITELIST": [
                "system idle process",
                "system"
            ],
            "SUSPICIOUS_NAMES": [
                "miner",
                "keylogger",
                "rat",
                "hacktool",
                "backdoor",
                "botnet"
            ],
            "SUSPICIOUS_PATHS": [
                "temp",
                "appdata\\roaming",
                "/tmp",
                "/var/tmp"
            ],
            "MANUAL_TERMINATE_PIDS": []
        }

    def load_config(self):
        cfg = self.default()
        if os.path.exists(self.config_file):
            try:
                with open(self.config_file, 'r', encoding='utf-8') as f:
                    loaded = json.load(f)
                if isinstance(loaded, dict):
                    cfg.update(loaded)
            except Exception as e:
                print(f"⚠️ Error reading config ({self.config_file}): {e}")
        else:
            try:
                with open(self.config_file, 'w', encoding='utf-8') as f:
                    json.dump(cfg, f, indent=4)
                print(f"📝 Created default config: {self.config_file}")
            except Exception as e:
                print(f"⚠️ Failed to create config file: {e}")
        return cfg
