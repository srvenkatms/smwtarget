"""Loopback-only HTTPS development listener; never starts the evidence runtime."""
import argparse
import json
from pathlib import Path

from .case_handoff import unique_fields
from .evidence import invalid_constant
from .evidence_api import settings_from_environment
from .utility_admin import create_admin_app
from .utility_config import LocalConfigurationStore


def run():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path, required=True, help="Local development SQLite path")
    parser.add_argument("--assignments", type=Path, required=True, help="Reviewed server-side actor/utility permissions JSON")
    parser.add_argument("--cert", type=Path, required=True, help="Trusted development TLS certificate")
    parser.add_argument("--key", type=Path, required=True, help="Development TLS private key; never committed")
    parser.add_argument("--port", type=int, default=443)
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("Port must be from 1 to 65535")
    settings = settings_from_environment()
    if settings.hosting_mode != "direct-tls":
        parser.error("Local SQLite administration is available only in direct-tls development mode")
    # Origin validation intentionally does not allow an unreviewed localhost bypass.
    assignments = json.loads(args.assignments.read_text(encoding="utf-8"),
                             object_pairs_hook=unique_fields, parse_constant=invalid_constant)
    app = create_admin_app(settings, LocalConfigurationStore(args.database), assignments)
    app.run(host="127.0.0.1", port=args.port, ssl_context=(str(args.cert), str(args.key)),
            debug=False, use_reloader=False)


if __name__ == "__main__":
    run()
