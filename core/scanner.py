# core/scanner.py
import os
import re
import psutil


class ProcessScanner:
    def __init__(self, config, logger):
        self.config = config
        self.logger = logger
        self.cpu_warn = float(config.get("CPU_THRESHOLD_WARN", 50))
        self.cpu_severe = float(config.get("CPU_THRESHOLD_SEVERE", 80))
        self.mem_warn = float(config.get("MEM_THRESHOLD_WARN", 50))
        self.mem_severe = float(config.get("MEM_THRESHOLD_SEVERE", 80))
        self.suspicious_name_patterns = [
            (term, re.compile(rf"(?<![a-z0-9]){re.escape(term)}(?![a-z0-9])"))
            for term in (n.strip().lower() for n in config.get("SUSPICIOUS_NAMES", []))
            if term
        ]
        self.suspicious_paths = [
            p.replace("\\", "/").strip("/").lower()
            for p in config.get("SUSPICIOUS_PATHS", [])
            if p and p.strip("/")
        ]
        self.whitelist = {w.strip().lower() for w in config.get("WHITELIST", []) if w.strip()}

    def _is_whitelisted(self, name):
        stem = os.path.splitext(name)[0]
        return name in self.whitelist or stem in self.whitelist

    def _matches_suspicious_path(self, exe_path):
        if not exe_path:
            return False
        normalized = f"/{exe_path.replace(chr(92), '/').strip('/')}/"
        return any(f"/{path}/" in normalized for path in self.suspicious_paths)

    def scan_processes(self, limit=15, exclude_pid=None):
        suspicious_list = []
        for proc in psutil.process_iter(['pid', 'name', 'exe', 'cpu_percent', 'memory_percent']):
            try:
                pid = proc.info.get('pid', 0)
                raw_name = proc.info.get('name') or ""
                name = raw_name.lower()
                exe_path = (proc.info.get('exe') or "").lower()
                cpu = float(proc.info.get('cpu_percent') or 0.0)
                mem = float(proc.info.get('memory_percent') or 0.0)

                # Skip the monitor process itself
                if exclude_pid and pid == exclude_pid:
                    continue

                # Skip system-level idle processes (Windows noise)
                if pid == 0 or name in ("system idle process", "system"):
                    continue

                # Skip whitelisted processes
                if self._is_whitelisted(name):
                    continue

                reasons = []
                risk_score = 0

                # CPU thresholds
                if cpu >= self.cpu_severe:
                    reasons.append(f"High CPU (SEVERE): {cpu:.1f}%")
                    risk_score += 3
                elif cpu >= self.cpu_warn:
                    reasons.append(f"High CPU (WARN): {cpu:.1f}%")
                    risk_score += 1

                # Memory thresholds
                if mem >= self.mem_severe:
                    reasons.append(f"High MEM (SEVERE): {mem:.1f}%")
                    risk_score += 3
                elif mem >= self.mem_warn:
                    reasons.append(f"High MEM (WARN): {mem:.1f}%")
                    risk_score += 1

                # Suspicious name patterns (bounded to avoid substring false positives)
                if any(pattern.search(name) for _, pattern in self.suspicious_name_patterns):
                    reasons.append(f"Suspicious name pattern: {raw_name}")
                    risk_score += 2

                # Suspicious executable paths (segment-bounded)
                if self._matches_suspicious_path(exe_path):
                    reasons.append(f"Suspicious path: {exe_path}")
                    risk_score += 2

                if risk_score > 0:
                    suspicious_list.append({
                        "pid": pid,
                        "name": raw_name,
                        "cpu_percent": cpu,
                        "memory_percent": mem,
                        "risk_score": risk_score,
                        "reasons": reasons
                    })

            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue

        suspicious_list.sort(key=lambda item: (item["risk_score"], item["cpu_percent"]), reverse=True)
        return suspicious_list[:limit]

