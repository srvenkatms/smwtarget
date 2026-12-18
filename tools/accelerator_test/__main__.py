"""Launch the explicitly authorized loopback-only administrator test harness."""
import argparse
import logging
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "site"))

from .cloud import Cloud
from .server import Runs, create_app
from .hmi_receipts import HmiReceipts
from .sentinel import SentinelPreparation
from .sentinel_run import SentinelExecution


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--azure-config-dir", required=True, type=Path)
    parser.add_argument("--cli-python", required=True, type=Path)
    parser.add_argument("--receipts", required=True, type=Path)
    parser.add_argument("--port", type=int, default=8766)
    parser.add_argument("--hmi-receipts", action="append", type=Path,
                        help="Observe an existing named .local HMI run; read-only, no generation, models or emails")
    parser.add_argument("--sentinel-preparation", type=Path,
                        help="Show a saved Sentinel fixture/readiness check; never executes its pending stages")
    parser.add_argument("--sentinel-execution", type=Path,
                        help="Observe an actual native Sentinel-to-IQ intake journal; read-only, no generation/replay")
    parser.add_argument("--allow-workflow-test", action="store_true",
                        help="Authorize the bounded low-chlorine case and single approved-recipient email test")
    args = parser.parse_args()
    if not 1024 <= args.port <= 65535:
        parser.error("Use an unprivileged loopback port")
    logging.basicConfig(level=logging.INFO)
    cloud = Cloud(args.cli_python, args.azure_config_dir, allow_workflow_test=args.allow_workflow_test)
    hmi = HmiReceipts(args.hmi_receipts) if args.hmi_receipts else None
    sentinel = SentinelPreparation(args.sentinel_preparation) if args.sentinel_preparation else None
    execution = SentinelExecution(args.sentinel_execution) if args.sentinel_execution else None
    app = create_app(Runs(cloud, args.receipts), f"http://127.0.0.1:{args.port}",
                     hmi_receipts=hmi, sentinel_preparation=sentinel, sentinel_execution=execution)
    app.run(host="127.0.0.1", port=args.port, debug=False, use_reloader=False)


if __name__ == "__main__":
    main()
