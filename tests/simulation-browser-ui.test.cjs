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
