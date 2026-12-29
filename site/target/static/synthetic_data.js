"use strict";
const SyntheticData = (() => {
  const guid = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
  function validate(value, utility = "utility-demo-001") {
    if (!["utility-demo-001", "utility-sync"].includes(utility)
        || value?.utilityId !== utility || !Object.hasOwn(value, "run")
        || value.run !== null && (!guid.test(value.run.runId)
          || !["upload-accepted", "upload-outcome-unknown"].includes(value.run.status)
          || !["normal", "gap", "concern"].includes(value.run.scenario)))
      throw new Error("Synthetic run differs from the authorized scope.");
    if (value.ingestion && (!value.run || ![3, 6].includes(value.ingestion.expected)
        || !Number.isInteger(value.ingestion.queryable) || value.ingestion.queryable < 0
        || value.ingestion.queryable > value.ingestion.expected
        || value.ingestion.complete !== (value.ingestion.queryable === value.ingestion.expected)))
      throw new Error("Invalid ingestion result; no assessment is implied.");
    if (value.runs !== undefined && (!Array.isArray(value.runs) || value.runs.length > 64
        || new Set(value.runs.map(run => run.runId)).size !== value.runs.length
        || value.runs.some(run => !guid.test(run.runId)
          || !["upload-accepted", "upload-outcome-unknown"].includes(run.status)
          || !["normal", "gap", "concern"].includes(run.scenario))
        || value.latestRunId !== (value.runs.at(-1)?.runId || null)
        || value.run && !value.runs.some(run => run.runId === value.run.runId
          && run.scenario === value.run.scenario && run.status === value.run.status)))
      throw new Error("Invalid saved run selection.");
    return value;
  }
  function create(document, api, basePath) {
    const el = name => document.getElementById("synthetic-" + name);
    const root = document.getElementById("synthetic-data");
    let utility = "", path = "";
    let generation = 0, connected = false, allowed = false, busy = false, loaded = false, current = null, uncertain = false;
    function buttons() {
      el("generate").disabled = !connected || !allowed || !loaded || busy || uncertain || !el("confirm").checked;
      el("read").disabled = !connected || busy;
      el("confirm").disabled = el("scenario").disabled = !connected || !allowed || busy || uncertain || !loaded;
    }
    function clear() {
      generation += 1; connected = allowed = loaded = busy = uncertain = false; current = null;
      root.hidden = true; el("confirm").checked = false; el("result").textContent = "";
      el("status").textContent = "Sign in and select the assigned lab utility."; buttons();
    }
    function render(value) {
      current = validate(value, utility);
      loaded = true;
      uncertain = current.run?.status === "upload-outcome-unknown";
      el("result").textContent = JSON.stringify(current, null, 2);
      el("status").textContent = uncertain ? "Submission outcome unknown. Held for operator inspection; do not retry."
        : current.ingestion?.complete ? "All exact records are queryable. No AI assessment was invoked by this button."
        : current.run ? "Upload accepted; ingestion may still be pending. Show ingestion result to check."
        : "Ready for one bounded synthetic batch.";
    }
    async function read() {
      if (!connected || busy) return;
      const ticket = generation;
      busy = true; buttons();
      try {
        const value = await api(path);
        if (ticket === generation) render(value);
      } catch (error) {
        if (ticket === generation) {
          loaded = false;
          el("status").textContent = error.message + " Read-only reload is required; no upload was retried.";
        }
      } finally { if (ticket === generation) { busy = false; buttons(); } }
    }
    el("confirm").addEventListener("change", buttons);
    el("read").addEventListener("click", read);
    el("generate").addEventListener("click", async () => {
      if (el("generate").disabled) return;
      const ticket = generation;
      const body = {runId: crypto.randomUUID(), previousRunId: current?.run?.runId || null,
        scenario: el("scenario").value, confirmed: el("confirm").checked};
      busy = uncertain = true; el("confirm").checked = false; buttons();
      try {
        const value = await api(path, body);
        if (ticket === generation) render(value);
      } catch (error) {
        if (ticket === generation)
          el("status").textContent = error.message + " Submission may have happened. Read the saved run; never retry the POST.";
      } finally { if (ticket === generation) { busy = false; buttons(); } }
    });
    clear();
    return {clear, async connect(selected, permissions) {
      clear();
      if (!["utility-demo-001", "utility-sync"].includes(selected)
          || !permissions.some(permission => ["view", "test-generate"].includes(permission))) return;
      utility = selected; path = `${basePath}/api/configuration/utilities/${utility}/synthetic-data`;
      connected = true; allowed = permissions.includes("test-generate"); root.hidden = false; await read();
    }};
  }
  return {create, validate};
})();
if (typeof module !== "undefined") module.exports = SyntheticData;
