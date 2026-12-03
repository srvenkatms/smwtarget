"""Explicit two-host runtime migration; never a normal startup operation."""
from datetime import datetime, timedelta, timezone
import hashlib
import json
import re
import subprocess
import uuid

ROLES = ("hmi", "gateway")
ADDRESSES = {"hmi": "10.50.2.4", "gateway": "10.50.4.4"}
ACTIONS = ("stage", "apply", "verify", "rollback")


def fingerprint(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def instant(value):
    if not isinstance(value, str):
        raise ValueError("An explicit UTC timestamp is required")
    result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if result.utcoffset() != timedelta(0):
        raise ValueError("Migration timestamps must explicitly use UTC")
    return result


def checked(spec, expected_scope, now, *, rollback=False):
    fields = {"version", "scope", "transactionId", "sourceSha", "imageSourceSha", "basePlanSha256",
              "createdAt", "expiresAt", "rollbackUntil", "previousImage", "targetImage",
              "imageApprovalReference", "registryDataEndpoints", "networkSha256", "runtimeFiles",
              "bindings", "guestBundleSha256"}
    if (not isinstance(spec, dict) or set(spec) != fields
            or spec.get("version") != 1 or spec.get("scope") != expected_scope
            or set(spec.get("bindings", {})) != set(ROLES)
            or not re.fullmatch(r"[a-f0-9]{32}", spec.get("transactionId", ""))
            or any(not re.fullmatch(r"[a-f0-9]{40}", spec.get(key, ""))
                   for key in ("sourceSha", "imageSourceSha"))
            or not re.fullmatch(r"[a-f0-9]{64}", spec.get("basePlanSha256", ""))
            or not re.fullmatch(r"[a-f0-9]{64}", spec.get("networkSha256", ""))
            or not re.fullmatch(r"[a-f0-9]{64}", spec.get("guestBundleSha256", ""))
            or not isinstance(spec.get("registryDataEndpoints"), list)
            or not spec["registryDataEndpoints"]
            or any(not isinstance(host, str) or not re.fullmatch(
                r"acrtgt[a-z0-9]+\.westus3\.data\.azurecr\.io", host)
                   for host in spec["registryDataEndpoints"])
            or not isinstance(spec.get("imageApprovalReference"), str)
            or not 1 <= len(spec["imageApprovalReference"]) <= 200):
        raise ValueError("Exact reviewed migration scope, source and pair bindings required")
    files = spec["runtimeFiles"]
    if (not isinstance(files, dict) or not 1 <= len(files) <= 100
            or not {"hmi.py", "hmi_server.py", "collector.py", "relay.py"} <= files.keys()
            or any(not re.fullmatch(r"[a-zA-Z0-9_-]+(?:/[a-zA-Z0-9_-]+)*\.(?:py|html|js|css|json)", name)
                   or not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest)
                   for name, digest in files.items())):
        raise ValueError("Exact safe runtime source-file fingerprints are required")
    created, expires, rollback_until = map(instant, (
        spec["createdAt"], spec["expiresAt"], spec["rollbackUntil"]))
    if (not timedelta(0) < expires - created <= timedelta(minutes=60)
            or not timedelta(0) < rollback_until - expires <= timedelta(minutes=10)
            or not created <= now < (rollback_until if rollback else expires)):
        raise ValueError("Migration command is expired, late or outside its bounded UTC lease")
    previous = spec.get("previousImage", "")
    match = re.fullmatch(r"(acrtgt[a-z0-9]+\.azurecr\.io)/target-runtime@sha256:[a-f0-9]{64}", previous)
    if (match is None or spec.get("targetImage") == previous
            or not re.fullmatch(re.escape(match[1]) + r"/target-runtime@sha256:[a-f0-9]{64}",
                                spec.get("targetImage", ""))):
        raise ValueError("A different immutable image in the same private repository is required")
    if spec["registryDataEndpoints"] != [match[1].removesuffix(".azurecr.io") + ".westus3.data.azurecr.io"]:
        raise ValueError("Only the existing registry's exact private regional endpoint is allowed")
    prefix = (f"/subscriptions/{expected_scope['subscriptionId']}/resourceGroups/"
              "rg-swutgt-u001-site/providers/")
    for role, binding in spec["bindings"].items():
        if (not isinstance(binding, dict) or set(binding) != {
                "id", "vmId", "principalId", "osDiskId", "nicId", "privateIP",
                "configSha256", "bootstrapSha256", "bootUnitSha256", "payloadSha256"}
                or binding.get("id", "").casefold()
                != (prefix + "Microsoft.Compute/virtualMachines/vm-tgt-" + role + "-r1").casefold()
                or binding.get("nicId", "").casefold()
                != (prefix + "Microsoft.Network/networkInterfaces/nic-tgt-" + role + "-r1").casefold()
                or binding.get("privateIP") != ADDRESSES[role]
                or not binding.get("osDiskId", "").casefold().startswith(
                    (prefix + "Microsoft.Compute/disks/").casefold())
                or any(str(uuid.UUID(binding[key])) != binding[key]
                       for key in ("vmId", "principalId"))
                or any(not re.fullmatch(r"[a-f0-9]{64}", binding.get(key, ""))
                       for key in ("configSha256", "bootstrapSha256", "bootUnitSha256", "payloadSha256"))):
            raise ValueError("Replacement generation, identity, network or configuration differs")
    return spec


def validate_receipt(spec, role, action, request, receipt):
    image = spec["previousImage"] if action in ("stage", "rollback") else spec["targetImage"]
    expected = {"transactionId": spec["transactionId"], "specSha256": fingerprint(spec),
                "sourceSha": spec["sourceSha"], "role": role, "operation": action,
                "requestId": request, "vmId": spec["bindings"][role]["vmId"],
                "runtimeImage": image, "verified": True, "settingsPreserved": True,
                "evidencePreserved": True, "servicesHealthy": action in ("verify", "rollback")}
    if not isinstance(receipt, dict) or set(receipt) != set(expected) | {"observedAt"}:
        raise ValueError("Migration receipt has an unexpected or secret-bearing schema")
    if any(receipt[key] != value or type(receipt[key]) is not type(value)
           for key, value in expected.items()):
        raise ValueError("Migration receipt is stale or differs from its exact request/image binding")
    observed = instant(receipt["observedAt"])
    if not instant(spec["createdAt"]) <= observed < instant(
            spec["rollbackUntil"] if action == "rollback" else spec["expiresAt"]):
        raise ValueError("Migration receipt was produced outside its guest lease")
    return receipt


class MigrationFailed(RuntimeError):
    def __init__(self, receipt):
        super().__init__("Paired runtime migration failed; inspect its bounded rollback receipt")
        self.receipt = receipt


def transact(spec, scope, transport, persist, clock=lambda: datetime.now(timezone.utc)):
    """Transport must enforce the existing live-window/provider guards on every RPC."""
    checked(spec, scope, clock())
    report = {"transactionId": spec["transactionId"], "specSha256": fingerprint(spec),
              "status": "preparing", "receipts": [], "rollback": {},
              "acceptedForNormalStartup": False}
    persist(report)
    attempted = []
    try:
        transport.preflight(spec)
        for action in ("stage", "apply", "verify"):
            for role in ROLES:
                checked(spec, scope, clock())
                if role not in attempted:
                    attempted.append(role)
                request = uuid.uuid4().hex
                report.update(status=action, pending={"role": role, "requestId": request})
                persist(report)
                result = transport.run(spec, role, action, request)
                report["receipts"].append(validate_receipt(spec, role, action, request, result))
                report.pop("pending")
                persist(report)
        report["status"] = "verified-awaiting-parking-and-adoption"
        persist(report)
        return report
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        report.update(status="failed", failureType=type(error).__name__)
        if "pending" in report:
            report["failedRequest"] = report.pop("pending")
        for role in reversed(ROLES if attempted else ()):
            try:
                checked(spec, scope, clock(), rollback=True)
                request = uuid.uuid4().hex
                result = transport.run(spec, role, "rollback", request)
                report["rollback"][role] = validate_receipt(spec, role, "rollback", request, result)
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as rollback_error:
                report["rollback"][role] = {"verified": False,
                                             "failureType": type(rollback_error).__name__}
        report["rollbackVerified"] = (bool(attempted) and all(
            report["rollback"].get(role, {}).get("verified") is True for role in ROLES))
        persist(report)
        raise MigrationFailed(report) from None
