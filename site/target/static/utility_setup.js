"use strict";
const UtilitySetup = (() => {
  const sections = ["about", "equipment", "connections", "plant-context", "monitoring", "notifications",
    "procedure-links", "settings-file", "changes", "publication", "procedure-library"];
  const guid = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
  function destination(hash) {
    if (hash === "#security-review") return "/cases/?utilityId=utility-demo-001";
    const match = /^#monitoring-followup\/(utility-demo-001)\/([^/]+)$/.exec(hash);
    return match && guid.test(match[2]) ? "/cases/?" + new URLSearchParams({
      utilityId: match[1], source: "monitoring", caseId: match[2]}) : null;
  }
  function create(document, window) {
    const links = [...document.querySelectorAll(".section-nav > a, .section-nav > div > a")];
    function show() {
      const redirect = destination(window.location.hash);
      if (redirect) { window.location.replace(redirect); return; }
      const selected = window.location.hash.slice(1) || "about";
      const section = document.getElementById(selected);
      const valid = sections.includes(selected) && section && section.getAttribute("data-setup-available") !== "false";
      for (const id of sections) {
        const section = document.getElementById(id);
        if (section) section.hidden = !valid || id !== selected;
      }
      document.getElementById("configuration").hidden = !valid || ["publication", "procedure-library", "changes"].includes(selected);
      for (const link of links)
        link.setAttribute("aria-current", valid && link.getAttribute("href") === "#" + selected ? "step" : "false");
      if (valid) document.getElementById(selected).focus?.();
      else document.getElementById("status").textContent = "This setup section is unavailable. Choose a section from the menu.";
    }
    window.addEventListener("hashchange", show);
    let handlingInvalid = false;
    document.getElementById("configuration").addEventListener("invalid", event => {
      if (handlingInvalid) return;
      const section = event.target.closest("section");
      if (!section || !sections.includes(section.id)) return;
      handlingInvalid = true;
      queueMicrotask(() => { handlingInvalid = false; });
      window.location.hash = "#" + section.id;
      show(); event.target.focus();
    }, true);
    show();
    return {show};
  }
  return {create, destination, sections};
})();
if (typeof module !== "undefined") module.exports = UtilitySetup;
