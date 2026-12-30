(() => {
  "use strict";
  const nav = document.querySelector(".primary-nav[data-dashboard-navigation]");
  if (!nav) return;
  const links = Array.from(nav.querySelectorAll("[data-primary-page]"));
  function currentPage() {
    if (!["", "#signals", "#process", "#security", "#iq", "#knowledge", "#case",
      "#investigations", "#security-review"].includes(window.location.hash)) return;
    const investigation = ["#investigations", "#security-review"].includes(window.location.hash)
      && links.some(link => link.dataset.primaryPage === "investigations");
    const page = investigation ? "investigations" : "dashboard";
    for (const link of links) {
      if (link.dataset.primaryPage === page) link.setAttribute("aria-current", "page");
      else link.removeAttribute("aria-current");
    }
  }
  currentPage();
  window.addEventListener("hashchange", currentPage);
})();
