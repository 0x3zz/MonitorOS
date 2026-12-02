from core.monitor import SecurityMonitor


def main():
    print("🔍 Starting MonitorOS...\n")
    monitor = SecurityMonitor()
    monitor.monitor()


if __name__ == "__main__":
    main()

