"""Launch the explicitly authorized loopback-only administrator test harness."""
import argparse
import logging
from pathlib import Path

from .cloud import Cloud
from .server import Runs, create_app


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--azure-config-dir", required=True, type=Path)
    parser.add_argument("--cli-python", required=True, type=Path)
    parser.add_argument("--receipts", required=True, type=Path)
    parser.add_argument("--port", type=int, default=8766)
    parser.add_argument("--allow-workflow-test", action="store_true",
                        help="Authorize the bounded low-chlorine case and single approved-recipient email test")
    args = parser.parse_args()
    if not 1024 <= args.port <= 65535:
        parser.error("Use an unprivileged loopback port")
    logging.basicConfig(level=logging.INFO)
    cloud = Cloud(args.cli_python, args.azure_config_dir, allow_workflow_test=args.allow_workflow_test)
    app = create_app(Runs(cloud, args.receipts), f"http://127.0.0.1:{args.port}")
    app.run(host="127.0.0.1", port=args.port, debug=False, use_reloader=False)


if __name__ == "__main__":
    main()
