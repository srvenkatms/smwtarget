"""No PLC dependency: relay only drains committed evidence to private Monitor."""
import logging
import os
import time

from azure.core.exceptions import AzureError
from azure.identity import ManagedIdentityCredential
from azure.monitor.ingestion import LogsIngestionClient

from .outbox import Outbox

LOG = logging.getLogger(__name__)


def deliver(outbox, client, rule):
    batch = outbox.batch()
    if not batch:
        return
    stream = batch[0][1]
    selected = [(key, body) for key, name, body in batch if name == stream]
    client.upload(rule_id=rule, stream_name=stream, logs=[body for _, body in selected])
    outbox.ack([key for key, _ in selected])


def main():
    logging.basicConfig(level=logging.INFO)
    # The collector owns schema initialization; relay must not race initial file ownership.
    while not os.path.isfile("/data/outbox.db"):
        LOG.warning("Waiting for collector outbox initialization")
        time.sleep(2)
    outbox = Outbox("/data/outbox.db")
    client = LogsIngestionClient(os.environ["DCE_ENDPOINT"], ManagedIdentityCredential())
    delay = 2
    while True:
        try:
            deliver(outbox, client, os.environ["DCR_IMMUTABLE_ID"])
            delay = 2
        except AzureError:
            LOG.exception("Ingestion failed; committed events retained for replay")
            delay = min(delay * 2, 60)
        time.sleep(delay)


if __name__ == "__main__":
    main()
