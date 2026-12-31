"use strict";
const UtilityNavigation = (() => {
  const routes = {"utility-demo-001": "/#signals", "utility-sync": "/utilities/utility-sync/#signals"};
  function validate(value) {
    if (!Array.isArray(value?.utilities) || value.utilities.length > 32
        || new Set(value.utilities.map(item => item?.utilityId)).size !== value.utilities.length
        || value.utilities.some(item => typeof item?.utilityId !== "string" || !/^[a-z0-9][a-z0-9-]{0,63}$/.test(item.utilityId)
          || typeof item.displayName !== "string" || !item.displayName.trim() || item.displayName.length > 128))
      throw new Error("Assigned utility list is invalid; no utility selection restored.");
    return value.utilities;
  }
  function create(document, select, status, current, clear, navigate) {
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
      navigate(routes[selected]);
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
  return {validate, create};
})();
if (typeof module !== "undefined") module.exports = UtilityNavigation;
