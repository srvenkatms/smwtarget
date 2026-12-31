(() => {
  "use strict";
  const nav = document.querySelector(".primary-nav[data-dashboard-navigation]");
  if (!nav) return;
  const links = Array.from(nav.querySelectorAll("[data-primary-page]"));
  if (window.location.search) {
    const query = new URLSearchParams(window.location.search), run = query.get("runId");
    if ([...query.keys()].length === 1 && query.getAll("runId").length === 1
        && /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(run)) {
      for (const link of links.filter(link => ["dashboard", "evidence"].includes(link.dataset.primaryPage))) {
        const target = new URL(link.href, window.location.href);
        if (target.origin === new URL(window.location.href).origin && target.pathname === window.location.pathname) {
          target.search = query.toString(); link.href = target.href;
        }
      }
    }
  }
  function currentPage() {
    const known = (nav.dataset?.defaultPrimary === "evidence" ? ["", "#dashboard", "#signals", "#evidence"]
      : ["", "#dashboard", "#signals", "#evidence", "#process", "#security", "#iq", "#knowledge", "#case",
        "#investigations", "#security-review"]).includes(window.location.hash);
    if (!known && (nav.dataset?.defaultPrimary !== "evidence" || window.location.hash === "#main-content")) return;
    const investigationRequested = ["#investigations", "#security-review"].includes(window.location.hash);
    const investigation = investigationRequested && links.some(link => link.dataset.primaryPage === "investigations");
    let page = !known ? null : investigation ? "investigations" : investigationRequested ? null
      : window.location.hash === "#dashboard" ? "dashboard"
      : window.location.hash ? "evidence" : nav.dataset?.defaultPrimary || "dashboard";
    if (page && !links.some(link => link.dataset.primaryPage === page)) page = "dashboard";
    for (const link of links) {
      if (link.dataset.primaryPage === page) link.setAttribute("aria-current", "page");
      else link.removeAttribute("aria-current");
    }
  }
  currentPage();
  window.addEventListener("hashchange", currentPage);
})();
