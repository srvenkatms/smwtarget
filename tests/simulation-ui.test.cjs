const test = require("node:test");
const assert = require("node:assert/strict");
const vm = require("node:vm");
const {readFileSync} = require("node:fs");
const html = readFileSync(require("node:path").join(__dirname,
  "../docs/simulations/data-decision-simulation.html"), "utf8");

function simulation() {
  const nodes = new Map();
  function createNode(id = "", className = "") {
    let text = "";
    const classes = new Set(className.split(/\s+/).filter(Boolean));
    const node = {
      id, children: [], events: {}, dataset: {}, value: "", checked: false, disabled: false,
      get textContent() { return text + this.children.map(child => child.textContent).join(""); },
      set textContent(value) { text = String(value); this.children = []; },
      classList: {
        add(...values) { values.forEach(value => classes.add(value)); },
        remove(...values) { values.forEach(value => classes.delete(value)); },
        contains(value) { return classes.has(value); }
      },
      append(...children) { this.children.push(...children); },
      prepend(...children) { this.children.unshift(...children); },
      replaceChildren(...children) { text = ""; this.children = children; },
      setAttribute() {},
      toggleAttribute(name, force) { assert.equal(name, "hidden"); this.hidden = force; },
      querySelector(selector) {
        assert.equal(selector, "[data-node-status]");
        return this.label ||= createNode();
      },
      addEventListener(name, callback) { this.events[name] = callback; },
      click() { if (!this.disabled) this.events.click?.(); }
    };
    if (id) nodes.set(id, node);
    return node;
  }
  for (const match of html.matchAll(/<[^>]+\bid="([^"]+)"[^>]*>/g)) {
    createNode(match[1], match[0].match(/\bclass="([^"]+)"/)?.[1]);
  }
  const node = id => {
    assert.ok(nodes.has(id), `Missing DOM node ${id}`);
    return nodes.get(id);
  };
  node("scenario").value = "impact";
  node("speed").value = "1";
  node("packet").value = "records";
  const note = createNode();
  note.textContent = html.match(/<p class="map-note">(.*?)<\/p>/s)[1];
  const document = {
    body: {dataset: {}}, getElementById: node,
    createElement: () => createNode(), createTextNode: text => ({textContent: text}),
    querySelector: selector => { assert.equal(selector, ".map-note"); return note; },
    querySelectorAll: selector => [...nodes.values()].filter(item => item.classList.contains(selector.slice(1)))
  };
  vm.runInNewContext(html.match(/<script>([\s\S]*?)<\/script>/)[1], {
    document, window: {matchMedia: () => ({matches: true})},
    setTimeout: () => 1, clearTimeout() {}, cancelAnimationFrame() {}
  });
  return {
    node, note, document,
    select(value) { node("scenario").value = value; node("scenario").events.change(); },
    finish() {
      for (let count = 0; count < 40 && !node("step").disabled; count++) node("step").click();
      assert.equal(node("step").disabled, true, "Simulation must reach its terminal stage");
    },
    packet(value) { node("packet").value = value; node("packet").events.change(); return JSON.parse(node("inspector").textContent); }
  };
}

for (const deliveryFault of [false, true]) {
  test(`Sentinel design preserves independent intake and cannot approve genuine review (mail fault: ${deliveryFault})`, () => {
    const ui = simulation();
    ui.select("sentinel-design");
    ui.node("delivery-fault").checked = deliveryFault;
    ui.node("delivery-fault").events.change();
    assert.equal(ui.node("map").hidden, true);
    assert.equal(ui.node("sentinel-map").hidden, false);
    assert.match(ui.note.textContent, /DESIGN SIMULATION \/ NOT LIVE AZURE VERIFICATION/);
    ui.finish();
    const {records} = ui.packet("records");
    assert.equal(records.length, 67);
    assert.equal(records.filter(item => item.source === "plant").length, 31);
    assert.equal(records.filter(item => item.source === "hmi-audit" && item.action === "failed-login").length, 5);
    assert.equal(records.filter(item => item.source === "collection-health").length, 31);
    assert.equal(Math.max(...records.map(item => Date.parse(item.observedAt))) -
      Math.min(...records.map(item => Date.parse(item.observedAt))), 15 * 60 * 1000);
    for (const id of ["s-job", "s-worker", "s-blob", "s-index", "s-ack"]) {
      assert.equal(ui.node(id).classList.contains("done"), true, id);
      assert.match(ui.node(id).label.textContent, /Simulated \/ not Azure verified/);
    }
    assert.equal(ui.node("s-notice").classList.contains(deliveryFault ? "error" : "done"), true);
    assert.equal(ui.node("notice-count").textContent, deliveryFault ? "0" : "1");
    assert.equal(ui.node("tool-count").textContent, "0 / 3");
    assert.equal(ui.node("s-human").classList.contains("waiting"), true);
    assert.equal(ui.node("review").disabled, true);
    assert.equal(ui.node("review").hidden, true);
    ui.node("review").click();
    assert.equal(ui.packet("assessment").humanAcknowledged, false);
    assert.equal(ui.packet("assessment").historical, null);
    assert.match(ui.node("finding").textContent, /not live Azure verification/);
    const timeline = ui.node("timeline").textContent;
    assert.ok(timeline.indexOf("Acknowledge only after durable persistence") <
      timeline.indexOf("Append the Cosmos case index"), "Newest-first log preserves persistence before ack");
  });
}

test("switching away from Sentinel restores all existing operational scenario branches", () => {
  const ui = simulation();
  ui.select("sentinel-design");
  ui.finish();
  for (const [scenario, outcome, hasCase] of [
    ["impact", "observed-anomaly", true], ["security", "no-impact-observed", true],
    ["explained", "explained-change", true], ["gap", "insufficient-evidence", false],
    ["normal", "no-concern", false], ["reader-fault", "reader-unavailable", true]
  ]) {
    ui.select(scenario);
    assert.equal(ui.node("map").hidden, false);
    assert.equal(ui.node("sentinel-map").hidden, true);
    assert.equal(ui.node("review").hidden, false);
    ui.finish();
    const result = ui.packet("assessment");
    assert.equal(result.outcome, outcome, scenario);
    assert.equal(Boolean(result.caseId), hasCase, scenario);
  }
});
