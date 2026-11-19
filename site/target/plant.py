"""Azure-emulated physical process; actual control logic runs in OpenPLC."""
import logging
import os
import struct
import time
from pathlib import Path

from pymodbus.client import ModbusTcpClient
from pymodbus.exceptions import ModbusException

from .registers import READ_COUNT, from_block

LOG = logging.getLogger(__name__)


def step(level, chlorine, outputs, seconds=1):
    pump = outputs["PumpState"]
    level = min(100, max(0, level + (0.12 if pump else 0) * seconds - 0.06 * seconds))
    chlorine = min(5, max(0, chlorine + (outputs["DoseRate"] * 0.001 - chlorine * 0.001) * seconds))
    return level, chlorine, 3.6


def inputs(path, values):
    path = Path(path)
    temporary = path.with_suffix(".tmp")
    temporary.write_bytes(struct.pack(">3H", *(round(v * 100) for v in values)))
    temporary.replace(path)


def main():
    logging.basicConfig(level=logging.INFO)
    path = os.environ.get("SWU_SENSOR_FILE", "/sensors/inputs.bin")
    level, chlorine = 65.0, 1.0
    inputs(path, (level, chlorine, 3.6))
    client = ModbusTcpClient("127.0.0.1", port=1502, timeout=3, retries=0)
    while True:
        try:
            if not client.connect():
                raise ConnectionError("OpenPLC unavailable")
            response = client.read_holding_registers(0, count=READ_COUNT)
            if response.isError():
                raise ConnectionError(f"OpenPLC snapshot failed: {response}")
            level, chlorine, flow = step(level, chlorine, from_block(response.registers))
            inputs(path, (level, chlorine, flow))
        except (OSError, ConnectionError, ModbusException):
            LOG.exception("Plant input update failed; last sensor frame is stale")
            client.close()
        time.sleep(1)


if __name__ == "__main__":
    main()
