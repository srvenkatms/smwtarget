"""One explicitly approved append-only Utility-Sync recovery, never a worker retry."""
from copy import deepcopy
from datetime import timedelta
import hashlib
import json
import re
import uuid

from .evidence import utc
from .monitoring_followup import AGENTS, FollowupConflict, FollowupUnavailable, _history_source_hash
from .monitoring_state import DAILY_ASSESSMENT_LIMIT
from .monitoring_workflow import EXPECTED_FAILURES, _identity
from .sync_followup import RECOVERY_ENGINE, SUCCESSOR_ENGINE, THIRD_ENGINE, SyncFollowup, checked_recovery
from .utility_config import configuration_digest, encoded, fields
from .utility_scope import UTILITY_SYNC

CASE_ID = "a6760cb1-fa43-547d-95aa-5814858c525f"
RUN_ID = "cb4a21fb-c381-403f-a5da-8af6dc40ac9a"
ORIGINAL_SHA256 = "b19b218ec42e02833cb6726633b09c1284820ebe44a5c1d05aa75df3b12f6c86"
INITIAL_NOTICE_SHA256 = "c5de5fab19ac3a4dc9a2eea93e3bbb1a414480dcf3f2e189192c1e4db59ebd04"
CONFIGURATION_SHA256 = "fc90ede69d1a58a948217a5117970424754a8b54579f7e044ad1d4c3f57dc132"
CONTEXT_SHA256 = "0ef8ba7c0e9177f0fee45423e801e499450cf580d915bd1e226c2180d5c8dbff"
APPROVAL = {
    "kind": "explicit-user-approval-relayed-by-coordinator",
    "receivedAt": "2026-12-30T06:13:18.559Z",
    "coordinatorSessionId": "09955e12-b583-410e-a261-ac687f9f6658",
    "userResponse": "approved",
    "maximumModelRequests": 5,
    "maximumIQToolRounds": 2,
    "initialNoticeReplay": False,
    "humanFindingsApproval": False,
}
LIMITS = {"historical": 3, "responseCoordinator": 1, "exposureAssessment": 1}
PREDECESSOR_ID = "148ff754-cabd-5408-8a2b-0bd264cf5b7c"
SUCCESSOR_SCOPE = "utility-sync-advisory-recovery-attempt-2"
THIRD_SCOPE = "utility-sync-advisory-recovery-attempt-3"
THIRD_APPROVAL_AT = "2026-12-30T19:13:11.051Z"
THIRD_AUTHORIZATION_ID = "coordinator-user-turn:" + THIRD_APPROVAL_AT
THIRD_PREDECESSOR_ID = "e8e5e591-f463-58e7-8afe-b6d71893b32a"
FIRST_PREDECESSOR_SHA256 = "7f29f0b0cb6ddcac169fa5c9e17750777ad3aba3225a518e719748c7edc73567"
THIRD_PREDECESSOR_SHA256 = "e3b98b8b9ca5427ff7cb3b276002ea38d17fb43d1d75d623aee61cc7a0650c36"


def successor_authorization(value):
    expected = {key: APPROVAL[key] for key in (
        "kind", "coordinatorSessionId", "userResponse", "maximumModelRequests", "maximumIQToolRounds",
        "initialNoticeReplay", "humanFindingsApproval")}
    expected.update(scope=SUCCESSOR_SCOPE, attempt=2, caseId=CASE_ID, runId=RUN_ID,
                    predecessorRecoveryId=PREDECESSOR_ID, maximumNotificationSubmissions=1,
                    outputTokenLimit=8192, transcriptByteLimit=128000, automaticRetries=0)
    fields(value, " ".join((*expected, "authorizationId", "receivedAt", "predecessorSha256", "deploymentSha256")))
    if (encoded({key: value[key] for key in expected}) != encoded(expected)
            or not isinstance(value["authorizationId"], str)
            or re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,127}", value["authorizationId"]) is None
            or any(not isinstance(value[key], str) or re.fullmatch(r"[a-f0-9]{64}", value[key]) is None
                   for key in ("predecessorSha256", "deploymentSha256"))):
        raise FollowupConflict("A new exact-scope human approval identity, limits and immutable bindings are required")
    utc(value["receivedAt"])
    return deepcopy(value)


def successor_id(approval):
    return _identity(SUCCESSOR_SCOPE, CASE_ID, approval["authorizationId"])


def successor_predecessor(document, authorization):
    approval = successor_authorization(authorization)
    original_id = _identity("monitoring-follow-up", CASE_ID)
    if PREDECESSOR_ID not in document["followUps"]:
        raise FollowupConflict("Exact terminal-rejected predecessor is absent")
    predecessor = checked_recovery(document, CASE_ID, document["followUps"][PREDECESSOR_ID])
    own_id = successor_id(approval)
    rows = [row for row in document["followUps"].values()
            if row.get("concernId") == CASE_ID and str(row.get("engine", "")).startswith("utility-sync-recovery-")]
    if (len(rows) != len({row["id"] for row in rows})
            or {row["id"] for row in rows} not in ({PREDECESSOR_ID}, {PREDECESSOR_ID, own_id})
            or predecessor.get("engine") != RECOVERY_ENGINE or predecessor["status"] != "rejected"
            or predecessor["preparation"]["approval"] != APPROVAL
            or predecessor["preparation"]["recoveryId"] != PREDECESSOR_ID
            or configuration_digest(predecessor) != approval["predecessorSha256"]
            or configuration_digest(document["followUps"][original_id]) != ORIGINAL_SHA256
            or document["followUps"][original_id]["status"] != "held-unknown"
            or any(predecessor.get(key) is not None for key in ("draft", "findingsSha256", "notificationId", "review"))
            or not predecessor["stages"]
            or any(stage.get("status") != "rejected" or not stage.get("requestAudit")
                   or any(not row["receipt"].get("responseId") or not row["receipt"].get("responseSha256")
                          for row in stage["requestAudit"]) for stage in predecessor["stages"].values())
            or utc(approval["receivedAt"]) <= utc(predecessor["admittedAt"])):
        raise FollowupConflict("Exact immutable terminal-rejected predecessor and original hold are required")
    consumed = [predecessor["preparation"]["approval"], *(
        row["approval"] for row in document["scheduler"].get("standaloneProtocolDiagnostics", {}).values())]
    if any(utc(row["receivedAt"]) == utc(approval["receivedAt"])
           or row.get("authorizationId") == approval["authorizationId"] for row in consumed):
        raise FollowupConflict("Consumed recovery or diagnostic approval cannot authorize a new attempt")
    if own_id in document["followUps"]:
        own = checked_recovery(document, CASE_ID, document["followUps"][own_id])
        if (own.get("engine") != SUCCESSOR_ENGINE or own["preparation"]["approval"] != approval
                or own["preparation"]["recoveryId"] != own_id
                or configuration_digest(own["preparation"]["deployment"]) != approval["deploymentSha256"]
                or own["preparation"]["agentBindings"] != predecessor["preparation"]["agentBindings"]):
            raise FollowupConflict("Second attempt authorization/deployment/agent audit binding differs")
    return predecessor


def third_authorization(value):
    expected = {key: APPROVAL[key] for key in (
        "kind", "coordinatorSessionId", "maximumModelRequests", "maximumIQToolRounds",
        "initialNoticeReplay", "humanFindingsApproval")}
    expected.update(
        scope=THIRD_SCOPE, attempt=3, caseId=CASE_ID, runId=RUN_ID, userResponse="authorized",
        receivedAt=THIRD_APPROVAL_AT, authorizationId=THIRD_AUTHORIZATION_ID,
        firstRecoveryId=PREDECESSOR_ID, firstRecoverySha256=FIRST_PREDECESSOR_SHA256,
        predecessorRecoveryId=THIRD_PREDECESSOR_ID, predecessorSha256=THIRD_PREDECESSOR_SHA256,
        maximumNotificationSubmissions=1, outputTokenLimit=8192, transcriptByteLimit=128000, automaticRetries=0)
    fields(value, " ".join((*expected, "deploymentSha256")))
    if (encoded({key: value[key] for key in expected}) != encoded(expected)
            or not isinstance(value["deploymentSha256"], str)
            or re.fullmatch(r"[a-f0-9]{64}", value["deploymentSha256"]) is None):
        raise FollowupConflict("Only the exact newly approved third-attempt scope and immutable bindings are admitted")
    return deepcopy(value)


def third_predecessors(document, authorization):
    approval = third_authorization(authorization)
    own_id = _identity(THIRD_SCOPE, CASE_ID, approval["authorizationId"])
    if THIRD_PREDECESSOR_ID not in document["followUps"]:
        raise FollowupConflict("Exact second rejected recovery is absent")
    second = checked_recovery(document, CASE_ID, document["followUps"][THIRD_PREDECESSOR_ID])
    prior = deepcopy(document)
    prior["followUps"].pop(own_id, None)
    first = successor_predecessor(prior, second["preparation"]["approval"])
    if (second.get("engine") != SUCCESSOR_ENGINE or second["status"] != "rejected"
            or second["preparation"]["recoveryId"] != THIRD_PREDECESSOR_ID
            or configuration_digest(first) != approval["firstRecoverySha256"]
            or configuration_digest(second) != approval["predecessorSha256"]
            or any(second.get(key) is not None for key in ("draft", "findingsSha256", "notificationId", "review"))
            or not second["stages"]
            or any(stage.get("status") != "rejected" or not stage.get("requestAudit")
                   or any(not row["receipt"].get("responseId") or not row["receipt"].get("responseSha256")
                          for row in stage["requestAudit"]) for stage in second["stages"].values())
            or second["preparation"]["agentBindings"] != first["preparation"]["agentBindings"]
            or utc(approval["receivedAt"]) <= utc(second["admittedAt"])):
        raise FollowupConflict("Both exact immutable terminal-rejected predecessors and unchanged agent pins are required")
    consumed = [first["preparation"]["approval"], second["preparation"]["approval"], *(
        row["approval"] for row in document["scheduler"].get("standaloneProtocolDiagnostics", {}).values())]
    if any(utc(row["receivedAt"]) == utc(approval["receivedAt"])
           or row.get("authorizationId") == approval["authorizationId"] for row in consumed):
        raise FollowupConflict("Consumed approval cannot authorize the third attempt")
    if own_id in document["followUps"]:
        own = checked_recovery(document, CASE_ID, document["followUps"][own_id])
        if (own.get("engine") != THIRD_ENGINE or own["preparation"]["approval"] != approval
                or own["preparation"]["recoveryId"] != own_id
                or configuration_digest(own["preparation"]["deployment"]) != approval["deploymentSha256"]
                or own["preparation"]["agentBindings"] != second["preparation"]["agentBindings"]):
            raise FollowupConflict("Third-attempt authorization/deployment/agent audit binding differs")
    return second


class SyncRecovery(SyncFollowup):
    ENGINE = RECOVERY_ENGINE

    def __init__(self, engine, pins, read_run):
        super().__init__(engine.configuration, engine.workflow, engine.context, engine.evidence,
                         engine.models, clock=engine.clock)
        fields(pins, "sourceCommit image revision")
        if (not re.fullmatch(r"[a-f0-9]{40}", pins["sourceCommit"])
                or not re.fullmatch(r"acrtgtyrdoxikwabeak\.azurecr\.io/target-runtime@sha256:[a-f0-9]{64}", pins["image"])
                or not re.fullmatch(r"ca-swutgt-evidence--[0-9]{7}", pins["revision"])
                or not callable(read_run)):
            raise ValueError("Verified immutable deployment pins and actual synthetic-run reader required")
        self.pins, self.read_run = deepcopy(pins), read_run
        self.approval = deepcopy(APPROVAL)
        self.preparation = None

    def tick(self):
        raise FollowupConflict("Recovery requires explicit preparation and one-time execution, never a worker tick")

    def _follow_id(self, case_id):
        if case_id != CASE_ID:
            raise FollowupConflict("Only the explicitly approved Utility-Sync case is recoverable")
        return _identity("utility-sync-recovery", case_id, self.approval["receivedAt"])

    def _source(self, case_id):
        self._follow_id(case_id)
        source = super()._source(case_id)
        document, case, joined, binding, _ = source
        original = document["followUps"][_identity("monitoring-follow-up", case_id)]
        notice = document["notifications"][case["notificationId"]]
        if (self.configuration["enabled"] is not True
                or configuration_digest(original) != ORIGINAL_SHA256 or original["status"] != "held-unknown"
                or case != original["evidencePacket"]["concern"]
                or configuration_digest(notice) != INITIAL_NOTICE_SHA256
                or binding["configurationVersion"] != 1
                or binding["configurationSha256"] != CONFIGURATION_SHA256
                or binding["contextSha256"] != CONTEXT_SHA256
                or joined["utilityIQ"]["knowledge"] or notice["status"] not in ("submitted", "delivered")
                or notice.get("held") or notice["attempts"] != 1):
            raise FollowupConflict("Exact original hold, publication, omitted Coach and submitted initial notice required")
        return source

    def _agents(self):
        return {key: {"name": AGENTS[key], "version": model.agent_version, "host": model.host,
                      "path": model.path, "workspaceId": model.workspace, "utilityId": model.utility}
                for key, model in self.models.items()}

    def _history(self, source):
        packet = super()._history(source)
        packet["recoveryProvenance"] = {
            "approval": self.approval, "originalRunId": RUN_ID,
            "originalFollowupSha256": ORIGINAL_SHA256,
            "meaning": "New authoritative capture of the original case window; not an exact replay or a new incident.",
        }
        return packet

    def _run_binding(self, case):
        result = self.read_run(RUN_ID)
        run = result["run"]
        event_ids = result["eventIds"]
        if (result["utilityId"] != UTILITY_SYNC or run["runId"] != RUN_ID or run["scenario"] != "concern"
                or run["configurationVersion"] != 1 or run["configurationSha256"] != CONFIGURATION_SHA256
                or result["ingestion"] != {"expected": 6, "queryable": 6, "complete": True}
                or len(event_ids) != 6 or len(set(event_ids)) != 6
                or not {row["provenance"]["recordId"] for row in case["references"]}
                <= set(event_ids)):
            raise FollowupConflict("Exact original anomaly and all six authoritative EventIds required")
        return {"run": deepcopy(run), "ingestion": deepcopy(result["ingestion"]), "eventIds": sorted(event_ids)}

    def prepare(self):
        source = self._source(CASE_ID)
        document, case, _, binding, source_hash = source
        if (self._follow_id(CASE_ID) in document["followUps"] or document["lease"] is not None
                or document["assessmentDays"].get(self.clock().date().isoformat(), 0) + sum(LIMITS.values())
                > DAILY_ASSESSMENT_LIMIT
                or any(row["status"] in ("running", "sending") for collection in ("tasks", "notifications", "followUps")
                       for row in document[collection].values())):
            raise FollowupConflict("Recovery already admitted or another active/uncertain lease exists")
        packet = self._history(source)
        if any(row.get("status") in ("unavailable", "unauthorized", "invalid") or row.get("truncated")
               for row in packet["coverage"] if row["family"] in ("process", "health")):
            raise FollowupUnavailable("Required original historical source is unavailable or unbounded")
        captured = utc(packet["retrievedAt"])
        if not captured - timedelta(days=30) <= utc(packet["windows"]["before"][0]) < captured:
            raise FollowupUnavailable("Original history is outside the unchanged historical lookback")
        run = self._run_binding(case)
        historical_ids = {row["eventId"] for row in packet["observations"] + packet["health"]}
        if not set(run["eventIds"]) <= historical_ids:
            raise FollowupUnavailable("Required original process/health records are absent from checked history")
        initial = self.models["historical"].prepare(packet)
        body = json.loads(initial)
        body.update(parallel_tool_calls=False, tool_choice={"type": "function", "name": "utility_iq_read"})
        return {
            "schemaVersion": "1", "utilityId": UTILITY_SYNC, "caseId": CASE_ID, "runId": RUN_ID,
            "recoveryId": self._follow_id(CASE_ID), "approval": deepcopy(self.approval), "deployment": deepcopy(self.pins),
            "binding": binding, "sourceSha256": source_hash, "historySha256": _history_source_hash(packet),
            "originalFollowupSha256": ORIGINAL_SHA256, "caseSha256": configuration_digest(case),
            "initialNoticeSha256": configuration_digest(document["notifications"][case["notificationId"]]),
            "runSha256": configuration_digest(run), "preparedAt": packet["retrievedAt"],
            "expiresAt": (captured + timedelta(minutes=5)).isoformat(),
            "packetJson": encoded(packet), "packetSha256": configuration_digest(packet),
            "initialRequestJson": encoded(body), "initialRequestSha256": configuration_digest(body),
            "agentBindings": self._agents(),
            "requestLimits": deepcopy(LIMITS), "toolRoundLimit": 2, "outputTokenLimit": 8192,
            "transcriptByteLimit": 128000, "automaticRetries": 0,
            "dependentInputs": "Only validated results of this attempt and the pinned original source may form later requests.",
        }

    def _guard(self, case_id, token, source_hash, history_hash=None):
        source = super()._guard(case_id, token, source_hash, history_hash)
        document, case = source[:2]
        follow = document["followUps"][self._follow_id(case_id)]
        manifest = follow["preparation"]
        if (manifest != self.preparation or configuration_digest(manifest) != follow["preparationSha256"]
                or configuration_digest(document["notifications"][case["notificationId"]])
                != manifest["initialNoticeSha256"]
                or self.pins != manifest["deployment"]
                or self._agents() != manifest["agentBindings"]
                or configuration_digest(self._run_binding(case)) != manifest["runSha256"]):
            raise FollowupConflict("Approved preparation, exact run, initial notice or deployment/agent pins changed")
        return source

    def _stage(self, case_id, token, key, packet, source_hash, history_hash):
        if key not in LIMITS:
            raise FollowupConflict("No Coach or additional model stage is authorized")
        model = self.models[key]
        follow_id = self._follow_id(case_id)

        def audit(payload, record, ordinal):
            self._guard(case_id, token, source_hash, history_hash)
            body = json.loads(payload)
            if (ordinal > LIMITS[key] or len(payload) > 128000 or body.get("max_output_tokens") != 8192
                    or {"reasoning", "text", "tools"}.intersection(body)
                    or body.get("agent_reference") != {
                        "type": "agent_reference", "name": AGENTS[key], "version": model.agent_version}):
                raise FollowupConflict("Request is outside the approved pinned-agent wire limits")
            wire = payload.decode()
            wire_hash = hashlib.sha256(payload).hexdigest()
            if (key == "historical" and ordinal == 1
                    and wire != self.preparation["initialRequestJson"]):
                raise FollowupConflict("Initial request differs from the prepared exact wire")
            def save(_, follow):
                stage = follow["stages"][key]
                calls = stage.setdefault("requestAudit", [])
                if ordinal == len(calls) + 1 and record["status"] == "reserved":
                    calls.append({"ordinal": ordinal, "wireJson": wire, "wireSha256": wire_hash,
                                  "preparationSha256": follow["preparationSha256"], "receipt": record})
                elif (ordinal == len(calls) and calls[-1]["wireJson"] == wire
                      and calls[-1]["receipt"]["status"] == "reserved"):
                    calls[-1]["receipt"] = record
                else:
                    raise FollowupConflict("External request already marked; no repeat")
            self._change(follow_id, token, save)
        model.invocation_audit = audit
        try:
            return super()._stage(case_id, token, key, packet, source_hash, history_hash)
        except EXPECTED_FAILURES:
            def disposition(_, follow):
                stage = follow["stages"].get(key)
                if stage is not None:
                    if key == "historical" and self.ENGINE in (SUCCESSOR_ENGINE, THIRD_ENGINE):
                        stage["toolTrace"] = deepcopy(model.last_tool_trace)
                    receipts = [row["receipt"] for row in stage.get("requestAudit", [])]
                    stage["status"] = ("rejected" if receipts and all(
                        row.get("responseId") and row.get("responseSha256") for row in receipts)
                        else "held-unknown")
            self._change(follow_id, token, disposition)
            raise
        finally:
            del model.invocation_audit

    def _hold(self, follow_id, token, error):
        def hold(_, follow):
            follow.update(status="rejected" if any(stage["status"] == "rejected" for stage in follow["stages"].values())
                          else "held-unknown", error=type(error).__name__)
        self._change(follow_id, token, hold)

    def _admission(self, current, document, case):
        follow_id = self._follow_id(CASE_ID)
        original_id = _identity("monitoring-follow-up", CASE_ID)
        if (follow_id in current["followUps"] or current["cases"][CASE_ID] != case
                or configuration_digest(current["followUps"][original_id]) != ORIGINAL_SHA256
                or current["notifications"] != document["notifications"] or current["lease"] is not None
                or current["assessmentDays"] != document["assessmentDays"]):
            raise FollowupConflict("Recovery admission changed; no new attempt")

    def execute(self, manifest):
        if self.preparation is not None:
            raise FollowupConflict("This recovery executor was already used")
        expected = self.prepare()
        if ({key: value for key, value in manifest.items() if key not in ("packetJson", "packetSha256",
                "initialRequestJson", "initialRequestSha256", "preparedAt", "expiresAt")}
                != {key: value for key, value in expected.items() if key not in ("packetJson", "packetSha256",
                "initialRequestJson", "initialRequestSha256", "preparedAt", "expiresAt")}):
            raise FollowupConflict("Recovery manifest no longer matches authoritative source/pins")
        packet = json.loads(manifest["packetJson"])
        initial = json.loads(self.models["historical"].prepare(packet))
        initial.update(parallel_tool_calls=False, tool_choice={"type": "function", "name": "utility_iq_read"})
        if (encoded(packet) != manifest["packetJson"] or configuration_digest(packet) != manifest["packetSha256"]
                or _history_source_hash(packet) != manifest["historySha256"]
                or encoded(initial) != manifest["initialRequestJson"]
                or configuration_digest(initial) != manifest["initialRequestSha256"]
                or not utc(manifest["preparedAt"]) <= self.clock() < utc(manifest["expiresAt"])
                or utc(manifest["expiresAt"]) - utc(manifest["preparedAt"]) != timedelta(minutes=5)):
            raise FollowupConflict("Prepared packet/wire hashes or five-minute admission validity differ")
        self.preparation = deepcopy(manifest)
        token, now = str(uuid.uuid4()), self.clock()
        source = self._source(CASE_ID)
        document, case, joined, binding, source_hash = source
        follow_id = self._follow_id(CASE_ID)
        def reserve(current):
            self._admission(current, document, case)
            current["followUps"][follow_id] = {
                "id": follow_id, "utilityId": UTILITY_SYNC, "concernId": CASE_ID,
                "engine": self.ENGINE, "status": "running", "reservation": token,
                "admittedAt": now.isoformat(), "leaseUntil": (now + timedelta(minutes=15)).isoformat(),
                "preparation": deepcopy(manifest), "preparationSha256": configuration_digest(manifest),
                "sourceSha256": source_hash, "evidenceSourceSha256": manifest["historySha256"],
                "evidencePacket": packet, "evidencePacketJson": manifest["packetJson"], "stages": {},
            }
        self.store.mutate(UTILITY_SYNC, reserve)
        return self._continue(case, joined, binding, packet, source_hash, manifest["historySha256"], token, follow_id)


class SyncRecoverySuccessor(SyncRecovery):
    """Trusted maintenance only; no approval factory, worker path or HTTP admission."""

    ENGINE = SUCCESSOR_ENGINE

    def __init__(self, engine, pins, read_run, *, authorization=None):
        approval = successor_authorization(authorization)
        super().__init__(engine, pins, read_run)
        if configuration_digest(pins) != approval["deploymentSha256"]:
            raise FollowupConflict("Actual approved immutable deployment binding required")
        self.approval = approval

    def _follow_id(self, case_id):
        if case_id != CASE_ID:
            raise FollowupConflict("Only the explicitly approved Utility-Sync case is recoverable")
        return successor_id(self.approval)

    def _successor_source(self, document):
        predecessor = self._predecessor(document)
        own_id = self._follow_id(CASE_ID)
        if (utc(self.approval["receivedAt"]) > self.clock()
                or self._agents() != predecessor["preparation"]["agentBindings"]
                or document["lease"] is not None
                or any(row["status"] in ("running", "sending", "pending", "pending-eligibility",
                                         "reserved", "unknown", "held-unknown")
                       for collection in ("tasks", "notifications", "followUps")
                       for key, row in document[collection].items()
                       if key not in (own_id, _identity("monitoring-follow-up", CASE_ID)))
                or _identity("utility-sync-assessment-ready", UTILITY_SYNC, CASE_ID) in document["notifications"]):
            raise FollowupConflict("Changed agent/procedure context, active/unknown work or existing ready notice forbids admission")

    def _predecessor(self, document):
        return successor_predecessor(document, self.approval)

    def _source(self, case_id):
        source = super()._source(case_id)
        self._successor_source(source[0])
        return source

    def _admission(self, current, document, case):
        super()._admission(current, document, case)
        self._successor_source(current)
        if current["assessmentDays"].get(self.clock().date().isoformat(), 0) + sum(LIMITS.values()) > DAILY_ASSESSMENT_LIMIT:
            raise FollowupConflict("Shared daily budget cannot reserve the bounded new recovery")


class SyncRecoveryThird(SyncRecoverySuccessor):
    """Only this recorded third grant; no fourth attempt or general recovery factory."""

    ENGINE = THIRD_ENGINE

    def __init__(self, engine, pins, read_run, *, authorization=None):
        approval = third_authorization(authorization)
        SyncRecovery.__init__(self, engine, pins, read_run)
        if configuration_digest(pins) != approval["deploymentSha256"]:
            raise FollowupConflict("Actual approved immutable deployment binding required")
        self.approval = approval

    def _follow_id(self, case_id):
        if case_id != CASE_ID:
            raise FollowupConflict("Only the explicitly approved Utility-Sync case is recoverable")
        return _identity(THIRD_SCOPE, CASE_ID, self.approval["authorizationId"])

    def _predecessor(self, document):
        return third_predecessors(document, self.approval)
