const test = require("node:test");
const assert = require("node:assert/strict");
const {existsSync, readFileSync, mkdtempSync, writeFileSync, rmSync} = require("node:fs");
const {join} = require("node:path");
const {tmpdir} = require("node:os");
const {pathToFileURL} = require("node:url");
const {spawnSync} = require("node:child_process");

const browser = process.env.CHROME_PATH || [
  join(process.env.PROGRAMFILES || "", "Google", "Chrome", "Application", "chrome.exe"),
  join(process.env["PROGRAMFILES(X86)"] || "", "Microsoft", "Edge", "Application", "msedge.exe")
].find(path => existsSync(path));

test("real browser switches SVG layout between Sentinel and operational scenarios", {skip: !browser}, () => {
  const directory = mkdtempSync(join(tmpdir(), "sentinel-svg-regression-"));
  try {
    const source = readFileSync(join(__dirname, "../docs/simulations/data-decision-simulation.html"), "utf8");
    const harnessSource = readFileSync(join(__dirname, "../tools/accelerator_test/harness.js"), "utf8");
    const checks = async function (harnessSource) {
      const failures = [];
      const check = (condition, message) => { if (!condition) failures.push(message); };
      const node = id => document.getElementById(id);
      function visible(id) {
        const bounds = node(id).getBoundingClientRect();
        return bounds.width > 0 && bounds.height > 0;
      }
      function select(value) {
        node("scenario").value = value;
        node("scenario").dispatchEvent(new Event("change"));
      }
      check(visible("map") && !visible("sentinel-map"), "Initial operational SVG layout");
      select("sentinel-design");
      node("step").click();
      check(node("record-count").textContent === "67", "Sentinel scenario generated its 67 local fixtures");
      check(visible("sentinel-map") && !visible("map"), "Sentinel SVG must occupy layout; operational SVG must not");
      check(!node("sentinel-map").hasAttribute("hidden") && node("map").hasAttribute("hidden"), "SVG hidden attributes reflect selection");
      for (const scenario of ["impact", "security", "explained", "gap", "normal", "reader-fault"]) {
        select(scenario);
        node("step").click();
        check(visible("map") && !visible("sentinel-map"), `${scenario}: operational SVG restored`);
      }
      select("sentinel-design");
      node("step").click();
      check(visible("sentinel-map") && !visible("map"), "Repeated Sentinel selection restores layout");
      check(/design simulation \/ not live Azure verification/i.test(document.querySelector(".map-note").textContent),
        "Evergreen design-only caption");
      select("normal");
      for (const id of ["generate", "show-result", "harness-token", "workflow-test-enabled",
        "hmi-receipts-enabled", "sentinel-test-enabled", "sentinel-execution-enabled",
        "actual-status", "actual-details", "actual-flow-status", "confirm-delivery"]) {
        const element = document.createElement("div");
        element.id = id;
        element.value = ["sentinel-test-enabled", "sentinel-execution-enabled"].includes(id) ? "true" : "false";
        document.body.append(element);
      }
      node("notice-count").previousElementSibling.id = "notice-label";
      const notificationHeading = document.createElement("h2");
      notificationHeading.id = "notification-heading";
      document.body.append(notificationHeading);
      const option = document.createElement("option");
      option.value = "sentinel";
      node("scenario").append(option);
      window.fetch = async () => ({ok: true, json: async () => ({
        scenario: "sentinel", mode: "actual-azure-intake", runId: "read-only-browser-fixture",
        status: "blocked-private-connectivity", uploadedEventIds: [], steps: [
          {id: "ingestion", status: "pending"}, {id: "dispatch", status: "pending"}
        ]
      })});
      const harnessScript = document.createElement("script");
      harnessScript.textContent = harnessSource;
      document.body.append(harnessScript);
      await new Promise(resolve => setTimeout(resolve, 0));
      check(visible("sentinel-map") && !visible("map"), "Actual-receipt harness selects Sentinel SVG layout");
      check(/Actual Sentinel-to-IQ intake/.test(node("actual-status").textContent), "Actual receipt renderer executed");
      check(!node("s-job").classList.contains("done") && !node("s-ack").classList.contains("done"),
        "Browser receipt rendering invents no job or acknowledgment verification");
      const result = document.createElement("pre");
      result.id = "browser-regression-result";
      result.textContent = JSON.stringify({failures});
      document.body.append(result);
    };
    const page = join(directory, "simulation.html");
    writeFileSync(page, source.replace("</body>",
      `<script>(${checks.toString()})(${JSON.stringify(harnessSource)});</script></body>`));
    const result = spawnSync(browser, ["--headless", "--disable-gpu", "--no-first-run",
      `--user-data-dir=${join(directory, "profile")}`, "--virtual-time-budget=1000", "--dump-dom", pathToFileURL(page).href],
    {encoding: "utf8", timeout: 30000, maxBuffer: 2 * 1024 * 1024});
    assert.ifError(result.error);
    assert.equal(result.status, 0, result.stderr);
    const match = result.stdout.match(/<pre id="browser-regression-result">([^<]+)<\/pre>/);
    assert.ok(match, "Real browser must execute the page and report layout assertions");
    assert.deepEqual(JSON.parse(match[1]).failures, []);
  } finally {
    rmSync(directory, {recursive: true, force: true, maxRetries: 5, retryDelay: 100});
  }
});

test("real browser keeps utility generation beside Play and separates actual selected-run results", {skip: !browser}, () => {
  const directory = mkdtempSync(join(tmpdir(), "utility-simulation-regression-"));
  try {
    let source = readFileSync(join(__dirname, "../docs/simulations/data-decision-simulation.html"), "utf8");
    const fragment = readFileSync(join(__dirname, "../site/target/templates/simulation_data.html"), "utf8");
    const controls = fragment.split('{% if part == "controls" %}')[1].split("{% elif")[0];
    const panel = fragment.split('{% elif part == "panel" %}')[1].split("{% elif")[0];
    source = source.replace('<button id="step">', controls + '<button id="step">')
      .replace('<p class="hint">', panel + '<p class="hint">');
    const setup = function () {
      const utilityId = "utility-demo-001";
      window.testWrites = [];
      window.testRun = null;
      window.fetch = async (path, options = {}) => {
        let value;
        if (path.endsWith("/admin-config")) value = {authMode: "server-session", syntheticDataEnabled: true};
        else if (path === "/auth/session") value = {
          authenticated: true, expiresAt: Date.now() + 3600000, csrfToken: "x".repeat(43)};
        else if (path.endsWith("/api/configuration/utilities")) value = {
          utilities: [{utilityId, permissions: ["view", "test-generate"]}]};
        else if (path.includes("/synthetic-data")) {
          if (options.method === "POST") {
            const body = JSON.parse(options.body);
            window.testWrites.push({body, headers: options.headers});
            window.testRun = {runId: body.runId, scenario: body.scenario, status: "upload-accepted"};
          }
          value = {utilityId, run: window.testRun, runs: window.testRun ? [window.testRun] : [],
            latestRunId: window.testRun?.runId || null};
          if (window.testRun && options.method !== "POST") value.ingestion = {expected: 6, queryable: 6, complete: true};
        } else if (path.includes("/evidence?")) value = {
          utilityId, syntheticRunId: window.testRun.runId, records: [{payload: {ClResidual: .1}}]};
        else if (path.includes("/signals?")) value = {
          utilityId, syntheticRunId: window.testRun.runId, concerns: [], visibility: {status: "paused"}};
        else throw new Error("Unexpected request " + path);
        return {ok: true, json: async () => value};
      };
    };
    const checks = async function () {
      const failures = [], node = id => document.getElementById(id);
      const check = (condition, message) => { if (!condition) failures.push(message); };
      const settle = () => new Promise(resolve => setTimeout(resolve, 0));
      await settle();
      check(node("play").parentElement === node("utility-generate").parentElement, "Same-page adjacent controls");
      check(!node("utility-read").disabled && node("utility-generate").disabled, "Connected read-only initial state");
      check(window.testWrites.length === 0, "Opening page never uploads");
      node("scenario").value = "concern"; node("scenario").dispatchEvent(new Event("change"));
      node("utility-confirm").checked = true; node("utility-confirm").dispatchEvent(new Event("change"));
      check(!node("utility-generate").disabled, "Supported selected scenario and confirmation enable generation");
      node("utility-generate").click(); node("utility-generate").click();
      await settle();
      check(window.testWrites.length === 1 && window.testWrites[0].body.scenario === "concern", "Only one selected batch");
      check(window.testWrites[0]?.headers["X-WaterGuard-CSRF"] === "x".repeat(43), "Shared session adds CSRF");
      check(node("record-count").textContent === "0", "Upload does not advance demonstration counters");
      node("utility-read").click(); await settle();
      check(/"queryable": 6/.test(node("utility-result").textContent), "Exact ingestion result displayed");
      check(/"status": "paused"/.test(node("utility-result").textContent), "Real paused Signals distinct from ingestion");
      check(node("utility-evidence").getAttribute("href") === `/?runId=${window.testRun.runId}#process`, "Same-portal evidence link");
      node("step").click(); node("reset").click();
      check(window.testWrites.length === 1, "Demo step/reset cannot upload");
      check(node("utility-run").value === window.testRun.runId, "Demo reset preserves actual run selection");
      node("scenario").value = "sentinel-design"; node("scenario").dispatchEvent(new Event("change"));
      check(node("utility-generate").disabled, "Unsupported security scenario cannot upload");
      check(/"status": "paused"/.test(node("utility-result").textContent), "Demo selection cannot invent actual result");
      const result = document.createElement("pre");
      result.id = "utility-browser-result"; result.textContent = JSON.stringify({failures});
      document.body.append(result);
    };
    const scripts = ["workspace_session", "synthetic_data", "simulation_data"].map(name =>
      `<script>${readFileSync(join(__dirname, `../site/target/static/${name}.js`), "utf8")}</script>`).join("");
    const page = join(directory, "simulation.html");
    writeFileSync(page, source.replace("</body>",
      `<script>(${setup.toString()})();</script>${scripts}<script>(${checks.toString()})();</script></body>`));
    const result = spawnSync(browser, ["--headless", "--disable-gpu", "--no-first-run",
      `--user-data-dir=${join(directory, "profile")}`, "--virtual-time-budget=1500", "--dump-dom", pathToFileURL(page).href],
    {encoding: "utf8", timeout: 30000, maxBuffer: 2 * 1024 * 1024});
    assert.ifError(result.error);
    assert.equal(result.status, 0, result.stderr);
    const match = result.stdout.match(/<pre id="utility-browser-result">([^<]+)<\/pre>/);
    assert.ok(match, "Real browser must execute utility controls and report assertions");
    assert.deepEqual(JSON.parse(match[1]).failures, []);
  } finally {
    rmSync(directory, {recursive: true, force: true, maxRetries: 5, retryDelay: 100});
  }
});
