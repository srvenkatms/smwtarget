"use strict";
const UtilityNavigation = (() => {
  const routes = {"utility-demo-001": "/", "utility-sync": "/utilities/utility-sync/"};
  function evidenceViews(investigations = false) {
    return {
      dashboard: ["Dashboard", "Retained plant monitoring cases and separately authorized security investigations for utility-demo-001."],
      process: ["Process overview", "Collected water-process readings and feed health. Actual OpenPLC, simulated water process."],
      signals: ["Evidence & Signals", "Detailed plant readings, recent concerns and coverage for utility-demo-001. Refreshing reads saved results; it does not run an assessment."],
      security: ["Security & activity", "Five existing feeds: Windows Security, Linux authentication/services, firewall, VPN and HMI actions."],
      iq: ["IQ assets & history", "Versioned asset context and cited history. Candidate relationships require review."],
      knowledge: ["Document review", "Extract and inspect unreviewed document candidates. Nothing is published or saved."],
      case: ["Case drafts", "Prepare a source-cited packet for human review. Drafts are not saved or sent."],
      ...(investigations ? {investigations: ["Security investigations", "Review genuine investigation reports, source evidence and linked plant-impact status. No automatic investigation or equipment action."]} : {}),
    };
  }
  function evidenceView(hash, views, syntheticRun = false) {
    const requested = hash.replace(/^#/, "");
    const view = requested === "security-review" ? "investigations" : requested === "evidence" ? "signals"
      : requested || (syntheticRun ? "signals" : "dashboard");
    return Object.hasOwn(views, view) ? view : null;
  }
  function renderEvidence(document, views, view) {
    if (!Object.hasOwn(views, view)) throw new Error("Unsupported evidence view.");
    for (const other of Object.keys(views)) {
      document.getElementById(other + "-panel").hidden = other !== view;
      if (!["dashboard", "investigations"].includes(other)) {
        document.getElementById(other + "-tab").setAttribute("aria-current", other === view ? "location" : "false");
        document.getElementById(other + "-tab").setAttribute("aria-pressed", String(other === view));
      }
    }
    const navigation = document.getElementById("evidence-navigation"), tools = document.getElementById("evidence-tools");
    const hidden = ["dashboard", "investigations"].includes(view), more = ["iq", "knowledge", "case"].includes(view);
    const restoreFocus = navigation.contains?.(document.activeElement)
      && (hidden || tools.contains?.(document.activeElement) && !more);
    navigation.hidden = hidden; tools.open = more;
    if (restoreFocus) document.getElementById(hidden ? "main-content" : view + "-tab").focus?.();
    document.getElementById("view-title").textContent = views[view][0];
    document.getElementById("view-description").textContent = views[view][1];
    document.getElementById("view-description").hidden = !views[view][1];
    document.getElementById("signals-history").hidden = view !== "dashboard";
    document.getElementById("evidence-toolbar").hidden = ["dashboard", "investigations"].includes(view);
    if (view === "signals") document.getElementById("process-panel").hidden = false;
  }
  function bindEvidenceNavigation(document, navigate) {
    for (const view of Object.keys(evidenceViews()).filter(view => view !== "dashboard"))
      document.getElementById(view + "-tab").addEventListener("click", () => navigate(view));
  }
  function monitoringView(hash, utility) {
    if (!Object.hasOwn(routes, utility)) throw new Error("Unsupported monitoring utility.");
    if (!hash) return utility === "utility-demo-001" ? "dashboard" : "signals";
    if (hash === "#dashboard") return "dashboard";
    return ["#signals", "#evidence"].includes(hash) ? "signals" : "unavailable";
  }
  function renderMonitoring(document, utility, view) {
    if (!Object.hasOwn(routes, utility) || !["dashboard", "signals", "unavailable"].includes(view))
      throw new Error("Unsupported monitoring utility or view.");
    const sync = utility === "utility-sync";
    if (!sync) {
      renderEvidence(document, evidenceViews(!!document.getElementById("investigations-panel")), view);
      return;
    }
    document.getElementById("sync-dashboard-panel").hidden = view !== "dashboard";
    document.getElementById("sync-evidence-panel").hidden = view !== "signals";
    document.getElementById("sync-unavailable-panel").hidden = view !== "unavailable";
    document.getElementById("sync-view-title").textContent =
      view === "dashboard" ? "Dashboard" : view === "signals" ? "Evidence & Signals" : "Workspace unavailable";
  }
  function validate(value) {
    if (!Array.isArray(value?.utilities) || value.utilities.length > 32
        || new Set(value.utilities.map(item => item?.utilityId)).size !== value.utilities.length
        || value.utilities.some(item => typeof item?.utilityId !== "string" || !/^[a-z0-9][a-z0-9-]{0,63}$/.test(item.utilityId)
          || typeof item.displayName !== "string" || !item.displayName.trim() || item.displayName.length > 128))
      throw new Error("Assigned utility list is invalid; no utility selection restored.");
    return value.utilities;
  }
  function create(document, select, status, current, clear, navigate, view = () => "signals") {
    let grants = [];
    select.addEventListener("change", () => {
      const selected = select.value;
      if (!grants.some(item => item.utilityId === selected) || !Object.hasOwn(routes, selected)) {
        select.value = grants.some(item => item.utilityId === current) ? current : "";
        status.textContent = "No supported monitoring workspace is available for that utility. Scope is unchanged.";
        return;
      }
      if (selected === current) return;
      if (clear() === false) { select.value = current; return; }
      navigate(routes[selected] + (view() === "dashboard" ? "#dashboard" : "#signals"));
    });
    return {
      set(value) {
        grants = validate(value);
        const placeholder = document.createElement("option");
        placeholder.value = ""; placeholder.textContent = "Choose an authorized utility"; placeholder.disabled = true;
        select.replaceChildren(placeholder, ...grants.map(item => {
          const option = document.createElement("option"); option.value = item.utilityId;
          option.disabled = !Object.hasOwn(routes, item.utilityId);
          option.textContent = (item.displayName === item.utilityId ? item.utilityId : `${item.displayName} (${item.utilityId})`)
            + (option.disabled ? " - monitoring unavailable" : "");
          return option;
        }));
        const assigned = grants.some(item => item.utilityId === current);
        select.value = assigned ? current : ""; select.disabled = !grants.length;
        status.textContent = assigned ? "Switching changes the monitoring workspace, not its configuration."
          : "This page's utility is not assigned. Choose an authorized utility; no fallback is selected.";
        return assigned;
      },
      clear(message = "Sign in to choose an authorized monitoring utility.") {
        grants = []; select.replaceChildren(); select.disabled = true; status.textContent = message;
      },
    };
  }
  return {validate, create, evidenceViews, evidenceView, renderEvidence, bindEvidenceNavigation, monitoringView, renderMonitoring};
})();
if (typeof module !== "undefined") module.exports = UtilityNavigation;
