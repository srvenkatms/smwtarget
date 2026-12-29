"use strict";
const WaterGuardSession = (() => {
  let enabled = false, session = null;
  const channel = typeof window !== "undefined" && typeof BroadcastChannel !== "undefined"
    ? new BroadcastChannel("waterguard-session") : null;
  if (channel) channel.onmessage = event => {
    if (enabled && event.data === "signed-out") {
      session = null;
      window.dispatchEvent(new Event("waterguard-signed-out"));
    }
  };
  async function connect() {
    enabled = true;
    const response = await fetch("/auth/session", {credentials: "same-origin", cache: "no-store",
      redirect: "error", signal: AbortSignal.timeout(20000)});
    if (!response.ok) throw new Error("WaterGuard session service unavailable. No access restored.");
    const value = await response.json();
    if (value.authenticated !== false && (value.authenticated !== true
        || !Number.isFinite(value.expiresAt) || value.expiresAt <= Date.now()
        || typeof value.csrfToken !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(value.csrfToken)))
      throw new Error("Invalid WaterGuard session response.");
    session = value.authenticated ? value : null;
    return session;
  }
  function options(value = {}) {
    if (!enabled) return value;
    const headers = {...value.headers};
    delete headers.Authorization;
    if (!["GET", "HEAD"].includes(value.method || "GET") && session)
      headers["X-WaterGuard-CSRF"] = session.csrfToken;
    return {...value, credentials: "same-origin", headers};
  }
  function signIn() {
    const run = new URLSearchParams(window.location.search).get("runId");
    const utility = window.location.pathname === "/administration/simulation"
      ? new URLSearchParams(window.location.search).get("utilityId") : null;
    const target = window.location.pathname + (run ? "?" + new URLSearchParams({runId: run})
      : utility ? "?" + new URLSearchParams({utilityId: utility}) : "") + window.location.hash;
    window.location.assign("/auth/login?" + new URLSearchParams({returnTo: target}));
  }
  async function signOut() {
    const response = await fetch("/auth/logout", options({method: "POST", cache: "no-store",
      redirect: "error", signal: AbortSignal.timeout(20000)}));
    if (!response.ok) throw new Error("WaterGuard sign-out failed; server session revocation is not confirmed.");
    session = null;
    channel?.postMessage("signed-out");
    window.location.assign("/");
  }
  if (typeof window !== "undefined") window.addEventListener("focus", async () => {
    if (!enabled) return;
    const previous = session;
    try {
      const current = await connect();
      if (previous?.csrfToken !== current?.csrfToken) window.location.reload();
    } catch (error) {
      window.dispatchEvent(new Event("waterguard-session-unavailable"));
    }
  });
  return {connect, options, signIn, signOut};
})();
if (typeof module !== "undefined") module.exports = WaterGuardSession;
