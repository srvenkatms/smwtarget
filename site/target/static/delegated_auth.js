"use strict";
const TargetDelegatedAuth = (() => {
  const base64 = bytes => btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  function create(config, kind) {
    const scopes = config.scope?.split(" ") || [];
    const readScope = /^api:\/\/[a-f0-9-]{36}\/Evidence\.Read$/;
    const manageScope = /^api:\/\/[a-f0-9-]{36}\/Configuration\.Manage$/;
    if (!["evidence", "investigations"].includes(kind)
        || config.tenantId !== "bf1ec2d4-2d62-4f9f-9e96-5e82d57a79cf"
        || config.origin !== window.location.origin || !/^[a-f0-9-]{36}$/.test(config.clientId)
        || (kind === "investigations" ? scopes.length !== 1 || !manageScope.test(scopes[0])
          : !readScope.test(scopes[0]) || scopes.length > 2
            || scopes.length === 2 && scopes[1] !== scopes[0].replace(/\/Evidence\.Read$/, "/Configuration.Manage")))
      throw new Error("Unexpected delegated workspace scope/origin.");
    const key = "target-" + kind + "-pkce";
    let generation = 0;
    function clear() { generation++; sessionStorage.removeItem(key); }
    async function signIn() {
      if (!window.isSecureContext) throw new Error("Secure portal configuration is unavailable.");
      const ticket = generation;
      const verifier = base64(crypto.getRandomValues(new Uint8Array(32)));
      const state = kind + "." + base64(crypto.getRandomValues(new Uint8Array(32)));
      const challenge = base64(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier))));
      if (ticket !== generation) throw new Error("Sign-in was canceled; no redirect started.");
      sessionStorage.setItem(key, JSON.stringify({verifier, state, createdAt: Date.now()}));
      const query = new URLSearchParams({client_id: config.clientId, response_type: "code",
        redirect_uri: config.origin + "/", response_mode: "query", scope: config.scope,
        code_challenge: challenge, code_challenge_method: "S256", state});
      window.location.assign(`https://login.microsoftonline.com/${config.tenantId}/oauth2/v2.0/authorize?${query}`);
    }
    async function complete(callback) {
      const ticket = generation;
      const stored = sessionStorage.getItem(key); sessionStorage.removeItem(key);
      const pending = stored ? JSON.parse(stored) : null, age = Date.now() - pending?.createdAt;
      if (callback.has("error")) throw new Error("Entra sign-in did not complete; no access granted.");
      if (!callback.get("code") || !pending || pending.state !== callback.get("state")
          || typeof pending.verifier !== "string" || !pending.verifier
          || !Number.isFinite(age) || age < 0 || age > 600000)
        throw new Error("Expired or mismatched sign-in transaction.");
      const result = await fetch(`https://login.microsoftonline.com/${config.tenantId}/oauth2/v2.0/token`,
        {method: "POST", credentials: "omit", redirect: "error", signal: AbortSignal.timeout(20000),
          headers: {"Content-Type": "application/x-www-form-urlencoded"},
          body: new URLSearchParams({client_id: config.clientId, grant_type: "authorization_code",
            code: callback.get("code"), redirect_uri: config.origin + "/", scope: config.scope,
            code_verifier: pending.verifier})});
      if (!result.ok) throw new Error("Entra token exchange failed; check approved SPA registration/consent.");
      const token = await result.json();
      if (ticket !== generation) throw new Error("Sign-in was canceled; no session restored.");
      if (typeof token.access_token !== "string" || !token.access_token || token.token_type !== "Bearer"
          || !Number.isFinite(token.expires_in) || token.expires_in <= 0)
        throw new Error("Invalid token exchange response.");
      return {token: token.access_token, expiresAt: Date.now() + Math.min(token.expires_in, 3600) * 1000};
    }
    return {signIn, complete, clear};
  }
  return {create};
})();
if (typeof module !== "undefined") module.exports = TargetDelegatedAuth;
