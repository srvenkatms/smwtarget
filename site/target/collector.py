"""Read-only process adapter and authenticated HMI audit pull."""
import json
import logging
import os
import ssl
import time
import urllib.request
import uuid
from datetime import datetime, timezone

from pymodbus.client import ModbusTcpClient
from pymodbus.exceptions import ModbusException

from .outbox import Outbox
from .registers import READ_COUNT, from_block

LOG = logging.getLogger(__name__)


def event(source, kind, payload, event_id=None):
    observed = datetime.now(timezone.utc).isoformat()
    return {"TimeGenerated": observed, "ObservedAt": observed,
            "EventId": event_id or str(uuid.uuid4()), "UtilityId": "utility-demo-001",
            "Source": source, "Kind": kind, "Payload": json.dumps(payload, allow_nan=False),
            "Simulation": True, "SchemaVersion": "1"}


def main():
    logging.basicConfig(level=logging.INFO)
    outbox = Outbox("/data/outbox.db")
    context = ssl.create_default_context(cafile="/secrets/ca.pem")
    context.load_cert_chain("/secrets/client.pem", "/secrets/client.key")
    while True:
        try:
            with ModbusTcpClient(os.environ["PLC_HOST"], port=502, timeout=3, retries=0) as client:
                if not client.connect():
                    raise ConnectionError("PLC boundary unavailable")
                response = client.read_holding_registers(0, count=READ_COUNT)
                if response.isError():
                    raise ConnectionError(f"Read-only snapshot failed: {response}")
            outbox.append("Custom-TargetEvidence", event("plant", "process", from_block(response.registers)))
        except (OSError, ConnectionError, ModbusException):
            LOG.exception("Process collection failed")
            outbox.append("Custom-TargetEvidence", event("edge", "collection-error", {"source": "plant"}))
        try:
            url = os.environ["HMI_AUDIT_URL"] + "?after=" + str(outbox.cursor("hmi"))
            with urllib.request.urlopen(url, context=context, timeout=5) as response:
                audits = json.load(response)
            outbox.append_audits(audits["events"], audits["cursor"])
            outbox.append("Custom-TargetEvidence", event("hmi", "hmi-health", {"auditCursor": audits["cursor"]}))
        except (OSError, ValueError):
            LOG.exception("HMI audit collection failed")
            outbox.append("Custom-TargetEvidence", event("edge", "collection-error", {"source": "hmi"}))
        time.sleep(10)


if __name__ == "__main__":
    main()
