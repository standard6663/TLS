from tls_mitm.extract_nat import ConntrackMonitor
from tls_mitm.controller.Console import GatewayClient


if __name__ == "__main__":
    # monitor = ConntrackMonitor()
    gateway = GatewayClient()
    # monitor.start_monitoring()
    gateway.run()
