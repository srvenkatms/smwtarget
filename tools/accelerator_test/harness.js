/* External test controls; the canonical simulation does not import this file. */
(() => {
  "use strict";
  const scenario = document.getElementById("scenario");
  const generate = document.getElementById("generate");
  const status = document.getElementById("actual-status");
  const details = document.getElementById("actual-details");
  const token = document.getElementById("harness-token").value;
  const simulationButtons = ["play", "step", "reset", "review"].map(id => document.getElementById(id));
  let submitted = false;
  let recovered = false;
  const stages = {
    preflight: "Checking private lab and published configuration",
    "context-binding-verified": "Approved configuration binding verified",
    "upload-submitted": "Upload submitted; ingestion not yet verified",
    "awaiting-ingestion": "Waiting for records to become queryable",
    "ingestion-verified": "Exact generated records verified in Log Analytics",
    "assessment-submitted": "Actual IQ preparation and installed assessment running",
    completed: "Actual assessment completed",
    "failed-expectation": "Assessment completed; expected outcome not met",
    failed: "Test failed; inspect the error. No automatic replay."
  };
  function selection() {
    generate.disabled = submitted || scenario.value !== "normal";
  }
  function setNode(id, text, state) {
    const node = document.getElementById(id);
    node.classList.remove("active", "done", "error", "waiting");
    node.classList.add(state);
    node.querySelector("[data-node-status]").textContent = text;
  }
  function render(run) {
    status.textContent = (recovered ? "Existing run recovered; no new records submitted. " : "") +
      `${stages[run.stage] || run.stage} - run ${run.runId}` +
      (run.error ? `: ${run.error.message}` : "");
    details.textContent = JSON.stringify(run, null, 2);
    document.querySelector(".badge").textContent = "ACTUAL ACCELERATOR TEST / SYNTHETIC UTILITY INPUT";
    document.getElementById("run-status").textContent = run.stage;
    document.getElementById("step-title").textContent = stages[run.stage] || run.stage;
    document.getElementById("step-description").textContent =
      "Observed checkpoints only. No live security all-clear, scheduler test, email or equipment control.";
    document.getElementById("expected").textContent =
      "A cited no-concern process assessment within published limits. Native security coverage is not tested.";
    document.querySelector(".hint").hidden = true;
    const descriptions = document.getElementById("sources").querySelectorAll(".description");
    ["Plant snapshots + HMI health", "Native security not generated", "Real collector envelope"].forEach(
      (text, index) => { descriptions[index].textContent = text; });
    document.getElementById("record-count").textContent = run.ingestion?.queryable ?? 0;
    document.getElementById("case-count").textContent = "Not exercised";
    document.getElementById("tool-count").textContent = "Not traced";
    document.getElementById("notice-count").textContent = "Disabled";
    for (const id of ["case", "historical", "reader", "notice", "finding-node", "saved", "advisory", "human"]) {
      setNode(id, "Not exercised in this slice", "waiting");
    }
    setNode("sources", run.plan ? "Generated collector-format records" : "Checking readiness", run.plan ? "done" : "active");
    setNode("evidence", run.ingestion?.complete ? "Exact records queryable" : "Awaiting confirmation",
      run.ingestion?.complete ? "done" : "waiting");
    if (run.stage === "assessment-submitted") {
      setNode("iq", "Actual IQ + assessor running; no internal trace", "active");
      setNode("monitoring", "Awaiting actual assessment result", "waiting");
    }
    if (run.assessment) {
      setNode("iq", "Real IQ package returned", "done");
      setNode("monitoring", run.assessment.result.outcome, run.passed ? "done" : "error");
      setNode("validation", "Production result validation completed", "done");
      setNode("decision", run.assessment.result.outcome, run.passed ? "done" : "error");
      if (run.passed) setNode("normal", "Actual validated no-concern", "done");
      document.getElementById("finding").textContent = run.assessment.result.summary;
    }
    if (run.error) {
      if (!run.ingestion?.complete) setNode("evidence", "Ingestion not verified; run stopped", "error");
      setNode("monitoring", "Run failed - see receipt", "error");
    }
  }
  async function readRun() {
    const response = await fetch("/api/run", {headers: {"X-Harness-Token": token}});
    if (!response.ok) throw new Error(`Progress read failed: HTTP ${response.status}`);
    return response.json();
  }
  function follow(run) {
    if (!submitted) lockSimulation();
    render(run);
    if (!["completed", "failed-expectation", "failed"].includes(run.stage)) setTimeout(poll, 2000);
  }
  async function poll() {
    try {
      const run = await readRun();
      if (!run) throw new Error("Run receipt unavailable; do not regenerate automatically");
      follow(run);
    } catch (error) {
      status.textContent = error.message + ". Submission may still be running; do not regenerate.";
    }
  }
  function lockSimulation() {
    document.getElementById("reset").click();
    submitted = true;
    selection();
    scenario.disabled = true;
    document.getElementById("delivery-fault").disabled = true;
    document.getElementById("speed").disabled = true;
    simulationButtons.forEach(button => { button.disabled = true; });
  }
  document.getElementById("show-result").addEventListener("click", poll);
  generate.addEventListener("click", async () => {
    if (scenario.value !== "normal" || submitted) return;
    // Reset the local animation, then prevent it from replacing actual observed results.
    lockSimulation();
    status.textContent = "Checking for an existing test before submitting...";
    try {
      const existing = await readRun();
      if (existing) {
        recovered = true;
        follow(existing);
        return;
      }
      status.textContent = "Submitting explicit synthetic ingestion request...";
      const response = await fetch("/api/run", {
        method: "POST",
        headers: {"Content-Type": "application/json", "X-Harness-Token": token},
        body: JSON.stringify({scenario: "normal"})
      });
      if (response.status === 409) {
        recovered = true;
        await poll();
        return;
      }
      if (!response.ok) throw new Error(`Run submission failed: HTTP ${response.status}`);
      render(await response.json());
      await poll();
    } catch (error) {
      status.textContent = error.message + ". No automatic retry.";
    }
  });
  scenario.addEventListener("change", selection);
  scenario.value = "normal";
  scenario.dispatchEvent(new Event("change", {bubbles: true}));
  selection();
})();
