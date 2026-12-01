"""One explicitly admitted trial; bounded acceptance wait and mandatory final parking."""
import argparse
from datetime import datetime, timedelta, timezone
import json
import re
import sys
from time import sleep

import firewall_power
import lifecycle
import session_lifecycle as session
import site_power


def trial_policy(manifest, confirmation):
    trial = manifest.get("liveTrial")
    if (not isinstance(trial, dict) or set(trial) != {
            "approvalReference", "minutes", "vmRoles", "parkAfter", "casePersistence", "perception"}
            or trial["minutes"] != 60 or type(trial["minutes"]) is not int
            or trial["vmRoles"] != list(site_power.ROLES)
            or trial["parkAfter"] is not True or trial["casePersistence"] is not False
            or trial["perception"] is not False or not isinstance(trial["approvalReference"], str)
            or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,256}", trial["approvalReference"])
            or confirmation != "START swutgt-phase1 FOUR VMS FOR ONE 60 MINUTE TRIAL"):
        raise ValueError("Explicit four-VM, one-hour, final-parking trial admission required")
    session.check_session_budget(manifest, manifest["evidencePortal"]["monthlyCostPolicy"])
    return trial


def wait_acceptance(report):
    path = session.safe_path(lifecycle.ROOT / ".local" / "live-demo-acceptance.json")
    while datetime.now(timezone.utc) < datetime.fromisoformat(report["cleanupStartBy"]):
        if path.exists():
            signal = session.read(path)
            if signal != {"approvalReference": report["approvalReference"], "sourceSha": report["sourceSha"],
                          "acceptanceRecorded": True}:
                raise ValueError("Acceptance signal must match this exact admitted trial")
            return True
        sleep(5)
    return False


def run(manifest, plan, confirmation, acceptance=None):
    trial = trial_policy(manifest, confirmation)
    sha = session.fingerprint(plan)
    network = firewall_power.checked(plan, sha, manifest)
    if any(vm["initialPower"] != "PowerState/deallocated" for vm in network["vms"]):
        raise ValueError("Trial startup must remain distinct from originally stopped restoration")
    site_power.verify_paused_receipt(manifest)
    original_site = session.read(lifecycle.ROOT / ".local" / "site-power.json")
    if any(vm["wasRunning"] for vm in original_site["vms"]):
        raise ValueError("Original VM running intent needs separate restoration, not trial reinterpretation")
    path = session.safe_path(lifecycle.ROOT / ".local" / "live-demo-trial.json")
    if path.exists():
        raise ValueError("A trial receipt already exists; no implicit second trial or recurring authorization")
    started = datetime.now(timezone.utc)
    report = {
        "version": 1, "approvalReference": trial["approvalReference"], "sourceSha": session.source(),
        "startedAt": started.isoformat(), "deadline": (started + timedelta(minutes=60)).isoformat(),
        "cleanupStartBy": (started + timedelta(minutes=30)).isoformat(),
        "status": "restoring-firewall", "acceptanceSignalReceived": False,
        "liveAcceptanceVerified": False, "parkVerified": False,
        "originalVmPauseReceipt": original_site, "originalVmPauseSha256": session.fingerprint(original_site),
        "casePersistence": False, "perception": False,
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2)
    error = None
    try:
        firewall_power.resume(manifest, plan, sha, f"RESUME swutgt-phase1 PROTECTED FIREWALL {sha}",
                              manifest["evidencePortal"]["monthlyCostPolicy"])
        site_power.operate("resume", manifest)
        report["status"] = "starting-explicit-trial-vms"
        site_power.save(path, report)
        for vm in network["vms"]:
            if datetime.now(timezone.utc) >= datetime.fromisoformat(report["cleanupStartBy"]):
                raise RuntimeError("Trial startup exceeded acceptance time; final parking takes priority")
            if session.vm_bindings(manifest) != [
                    {key: entry[key] for key in ("id", "principalId", "vmId")} for entry in network["vms"]]:
                raise ValueError("VM generation or identity changed; no further trial starts")
            lifecycle.az("vm", "start", "--ids", vm["id"], "--no-wait")
        for vm in network["vms"]:
            site_power.wait_state(vm, "PowerState/running")
        report["status"] = "awaiting-live-acceptance"
        report["vmsRunningObservedAt"] = datetime.now(timezone.utc).isoformat()
        site_power.save(path, report)
        report["acceptanceSignalReceived"] = (acceptance or wait_acceptance)(report) is True
    except (ValueError, KeyError, OSError, RuntimeError) as failure:
        error = failure
        report["executionError"] = str(failure)
    finally:
        report["status"] = "parking"
        report["cleanupStartedAt"] = datetime.now(timezone.utc).isoformat()
        site_power.save(path, report)
        try:
            # This is explicit trial rollback, not rewriting the original stopped intent.
            if session.vm_bindings(manifest) != [
                    {key: vm[key] for key in ("id", "principalId", "vmId")} for vm in network["vms"]]:
                raise ValueError("VM generation changed before cleanup; replacements are not adopted")
            for vm in network["vms"]:
                if site_power.state(vm, allow_transitional=True) != "PowerState/deallocated":
                    lifecycle.az("vm", "deallocate", "--ids", vm["id"], "--no-wait")
            for vm in network["vms"]:
                site_power.wait_state(vm, "PowerState/deallocated")
            current_site = session.read(lifecycle.ROOT / ".local" / "site-power.json")
            if current_site.get("status") == "paused":
                site_power.verify_paused_receipt(manifest)
            firewall_power.rollback_pause(
                manifest, plan, sha, f"PARK swutgt-phase1 TRIAL FIREWALL AND FOUR VMS {sha}")
            properties = firewall_power.firewall_state()
            if (properties.get("provisioningState") != "Succeeded" or properties["ipConfigurations"]
                    or any(site_power.state(vm) != "PowerState/deallocated" for vm in network["vms"])):
                raise RuntimeError("Final four-VM/firewall parking verification failed")
            report.update(status="parked", parkVerified=True, completedAt=datetime.now(timezone.utc).isoformat())
        except (ValueError, KeyError, OSError, RuntimeError) as failure:
            report.update(status="cleanup-incomplete", cleanupError=str(failure))
            error = failure
        report["completedWithinPlannedDeadline"] = (
            datetime.now(timezone.utc) <= datetime.fromisoformat(report["deadline"]))
        site_power.save(path, report)
    if error is not None:
        raise error
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--plan", required=True)
    parser.add_argument("--confirmation", required=True)
    args = parser.parse_args()
    try:
        result = run(lifecycle.load_manifest(args.manifest), session.read(args.plan), args.confirmation)
        print(json.dumps({key: result[key] for key in (
            "status", "deadline", "acceptanceSignalReceived", "parkVerified", "completedWithinPlannedDeadline")}))
    except (ValueError, KeyError, OSError, RuntimeError) as error:
        print(f"BLOCKED/INCOMPLETE: {error}", file=sys.stderr)
        raise SystemExit(1) from error


if __name__ == "__main__":
    main()
