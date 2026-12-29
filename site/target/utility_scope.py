"""Explicit logical utilities sharing this lab; admission is not authorization."""
import uuid

DEFAULT_UTILITY = "utility-demo-001"
UTILITY_SYNC = "utility-sync"
ADMITTED_UTILITIES = (DEFAULT_UTILITY, UTILITY_SYNC)


def admitted_utility(value):
    if not isinstance(value, str) or value not in ADMITTED_UTILITIES:
        raise ValueError("Utility is outside the explicitly admitted lab scope")
    return value


def synthetic_event_id(utility, run_id, source, index):
    admitted_utility(utility)
    if source not in ("plant", "hmi") or type(index) is not int or not 0 <= index < 3:
        raise ValueError("Unsupported synthetic record identity")
    namespace = uuid.UUID(run_id)
    if str(namespace) != run_id:
        raise ValueError("A canonical synthetic run UUID is required")
    name = f"{source}:{index}"
    if utility != DEFAULT_UTILITY:
        name = f"{utility}:{name}"
    return str(uuid.uuid5(namespace, name))
