// Chromium AI Agent - hosted MCP handler (streamable HTTP, stateless) v9.4.12 (expanded scopes incl. cloud-platform for API enablement, absolute-URL google_api) via official OAuth: google_oauth_start / google_oauth_finish / google_api, per-user encrypted token stores; browser login route unchanged). LOCKED: when AGENT_TOKEN is set in the Vercel project env, every call must carry it as header "x-agent-key" (or Bearer, or ?key=). This keeps saved logins (Google etc.) private to the key holder. Per-user separation (v9.3): each key gets its own cookie store + state-repo namespace. google_login is a full state machine: email -> account picker -> password -> phone yes/no approval or SMS code -> done, and reports the real page state every call.
// Loads the checksummed core from GitHub chunks (5 parts, ?v=8) and adds on top:
//  - persistent session profiles: save_session / load_session / list_sessions tools
//  - auto-restore of saved logins on open_url, auto-save on close_browser and
//    after submitted form fills (cookies encrypted AES-256-GCM with SESSION_SECRET
//    or a fallback key; stored in the private chromium-agent-mcp-state GitHub repo
//    when GITHUB_TOKEN is set in the project env, else /tmp on this instance)
//  - google_login tool: fills the email/password from GOOGLE_EMAIL / GOOGLE_PASSWORD
//    in the project env and handles Google's phone approval: reads the number shown,
//    reports it so the user taps Yes + that number on their phone, then resumes and
//    saves the login (profiles "google" and "default"). Also accepts a code arg for
//    SMS-code challenges the user dictates.
//  - robust click: navigation race + fallback form submit so clicks navigate
//  - every screenshot returns inline AND is saved server-side for download_file
//  - recordings are saved server-side as rec-*.webm for download_file
//  - download_file also serves saved screenshot-*.png / rec-*.webm by filename
//  - auto-recovery: if the browser session reset, reopen the last page and retry
//  - v9.1: run_task/start_task now surface the brain's (LLM) error instead of
//    burning steps silently when the model call fails
import { createRequire } from "node:module";

const CORE_SHA = "e191ea47f613da62d8a2d4ed1100a995cdab35252ccd33c060cb9dce09a22185";
const CORE_BASE = "https://raw.githubusercontent.com/sameeredition333-crypto/chromium-agent-mcp-assets/main/core95.c";
const CORE_PARTS = 6;
const STATE_API = "https://api.github.com/repos/sameeredition333-crypto/chromium-agent-mcp-state/contents/profiles";
const CACHE_BUST = "18";

let core = null, loadErr = null;
async function loadCore() {
  if (core || loadErr) return;
  try {
    const b64 = (await Promise.all(
      Array.from({ length: CORE_PARTS }, (_, i) =>
        fetch(`${CORE_BASE}${i}?v=${CACHE_BUST}`).then(r => { if (!r.ok) throw new Error(`chunk ${i}: HTTP ${r.status}`); return r.text(); })
      )
    )).join("");
    let src = Buffer.from(b64, "base64").toString("utf8");
    if (!/^[\x20-\x7e\n\r\t]*$/.test(src.slice(0, 400))) throw new Error("reassembly looks wrong (non-ascii head)");
    const { createHash } = await import("node:crypto");
    const sha = createHash("sha256").update(src).digest("hex");
    if (sha !== CORE_SHA) throw new Error(`core sha mismatch: got ${sha}, want ${CORE_SHA}`);
    // v9.1 shim: surface silent brain (LLM) errors on run_task instead of burning steps quietly
    src = src.replace("catch{await new Promise(T=>setTimeout(T,2e3));continue}","catch(e){await new Promise(T=>setTimeout(T,2e3));globalThis.__brainErr=String(e&&e.message||e).slice(0,300);continue}");
    src = src.replace("return\"incomplete: hit step limit\"","return\"incomplete: hit step limit\"+(globalThis.__brainErr?\" (brain error: \"+globalThis.__brainErr+\")\":\"\")");
    src = src.replace("key:e.OPENAI_API_KEY,base:","key:String(e.OPENAI_API_KEY||\"\").replace(/\\s+/g,\"\"),base:");
    src = src.replace("a=J?J.history:(n.key===s?n.history:[])","a=J?J.history:(n.key===s&&n.history?n.history:[])"); // v9.1.3: same-task rerun on a warm instance passed undefined history (crash "reading 'slice'")
    const nodeRequire2 = createRequire(import.meta.url);
    const mod = { exports: {} };
    new Function("module", "exports", "require", "globalThis", src)(mod, mod.exports, nodeRequire2, globalThis);
    core = mod.exports;
    if (typeof core !== "function") throw new Error("core did not export a handler function");
  } catch (e) {
    loadErr = String((e && e.stack) || e).slice(0, 800);
    console.error("core load failed:", loadErr);
    core = null;
  }
}

const CORS = {
  "access-control-allow-origin": "*",
  "access-control-allow-methods": "GET, POST, DELETE, OPTIONS",
  "access-control-allow-headers": "content-type, mcp-session-id, mcp-protocol-version, accept, authorization, x-agent-key"
};
const sleep = ms => new Promise(r => setTimeout(r, ms));

function mcpSend(res, req, code, obj) {
  res.statusCode = code;
  res.setHeader("content-type", "application/json");
  for (const [k, v] of Object.entries(CORS)) res.setHeader(k, v);
  const sid = req.headers && req.headers["mcp-session-id"];
  if (sid) res.setHeader("mcp-session-id", sid);
  res.end(JSON.stringify(obj));
}
function ok(res, req, id, text, isError = false) {
  mcpSend(res, req, 200, { jsonrpc: "2.0", id, result: { content: [{ type: "text", text }], isError } });
}

function capture(res) {
  const chunks = [];
  const ow = res.write ? res.write.bind(res) : null;
  const oe = res.end.bind(res);
  res.write = c => { chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c)); return true; };
  res.end = c => { if (c) chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c)); return { oe, chunks }; };
  return () => { res.write = ow; res.end = oe; return { oe, chunks }; };
}
function parseCaptured(chunks) {
  try { return JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}"); } catch (e) { return null; }
}
function resultText(body) {
  return body && body.result && body.result.content && body.result.content[0] && body.result.content[0].text;
}
async function applyCookies(page, cookies) {
  let n = 0;
  for (const ck of cookies || []) { try { await page.setCookie(ck); n++; } catch (e) {} }
  return n;
}
const OAUTH_SCOPES = ["https://mail.google.com/", "https://www.googleapis.com/auth/drive", "https://www.googleapis.com/auth/calendar", "https://www.googleapis.com/auth/contacts", "https://www.googleapis.com/auth/tasks", "https://www.googleapis.com/auth/gmail.settings", "https://www.googleapis.com/auth/documents", "https://www.googleapis.com/auth/spreadsheets", "https://www.googleapis.com/auth/cloud-platform", "openid", "email", "profile"].join(" ");
async function saveAllCdp(page, name) {
  try {
    const cdp = await page.context().newCDPSession(page);
    const r = await cdp.send("Network.getAllCookies");
    const cookies = r.cookies || [];
    try { await cdp.detach(); } catch (e) {}
    return await globalThis.__profSave(name, { url: page.url(), cookies });
  } catch (e) { return await globalThis.__profSave(name); }
}

const NEW_TOOLS = [
  {
    name: "save_session",
    description: "Save the current login (cookies) and last page under a named profile so future sessions start logged in. Stored encrypted; permanent when GITHUB_TOKEN is set in the Vercel project env, otherwise kept on this server instance.",
    inputSchema: { type: "object", properties: { name: { type: "string" } } }
  },
  {
    name: "load_session",
    description: "Restore a saved session profile now: applies its cookies and returns to its last page.",
    inputSchema: { type: "object", properties: { name: { type: "string" } } }
  },
  {
    name: "list_sessions",
    description: "List saved session profiles with when each was saved.",
    inputSchema: { type: "object", properties: {} }
  },
  {
    name: "google_login",
    description: "Log the browser into a Google account so Gmail, Drive, Meet, Calendar and every Sign-in-with-Google button on any site use it. Each caller passes its OWN email and password as arguments (sessions are stored separately per key), or omits them to use the owner's account from the Vercel env. It fills the steps itself: email, account picker, password, phone approval (returns the number to tap Yes + that number on the phone; call again after approving) and SMS-code steps (call again with code). If no password is known it stops at the password step and says so. Never paste the password in chat.",
    inputSchema: { type: "object", properties: { email: { type: "string" }, password: { type: "string" }, code: { type: "string" } } }
  },
  {
    name: "google_oauth_start",
    description: "Start connecting a Google account the official way: returns an approval link the user opens in their OWN browser (no automation wall, works for any user). After they approve, call google_oauth_finish with the code from the address bar. Grants Gmail, Drive, Calendar, Contacts, Tasks, Gmail settings, Docs and Sheets.",
    inputSchema: { type: "object", properties: {} }
  },
  {
    name: "google_oauth_finish",
    description: "Finish the OAuth connection: pass the code=... value Google showed after the user approved. Stores that account's tokens encrypted under this caller's key.",
    inputSchema: { type: "object", properties: { code: { type: "string" } }, required: ["code"] }
  },
  {
    name: "google_api",
    description: "Call any Google API with the connected account's token (auto-refreshes): path like /gmail/v1/users/me/messages/send (POST), /drive/v3/files, /calendar/v3/users/me/events; optional body (JSON) and method.",
    inputSchema: { type: "object", properties: { path: { type: "string" }, method: { type: "string" }, body: { type: "object" } } }
  }
];

async function listProfiles() {
  if (process.env.GITHUB_TOKEN) {
    try {
      const base = STATE_API + (process.env.CHROMIUM_PROFILE_NS ? "/" + process.env.CHROMIUM_PROFILE_NS : "");
      const r = await fetch(base, { headers: { Authorization: "Bearer " + process.env.GITHUB_TOKEN, "User-Agent": "chromium-agent" } });
      if (!r.ok) return [];
      const j = await r.json();
      const out = [];
      for (const x of j.filter(f => f.name.endsWith(".json"))) {
        let saved = null;
        try {
          const g = await fetch(x.url, { headers: { Authorization: "Bearer " + process.env.GITHUB_TOKEN, "User-Agent": "chromium-agent", Accept: "application/vnd.github.raw" } });
          if (g.ok) saved = JSON.parse(await g.text()).saved;
        } catch (e) {}
        out.push({ name: x.name.replace(/\.json$/, ""), saved });
      }
      return out;
    } catch (e) { return []; }
  }
  try {
    const fs = await import("node:fs");
    const dir = process.env.CHROMIUM_PROFILES_DIR || "/tmp/chromium-agent-profiles";
    return fs.readdirSync(dir).filter(f => f.endsWith(".json")).map(f => {
      let saved = null;
      try { saved = JSON.parse(fs.readFileSync(dir + "/" + f, "utf8")).saved; } catch (e) {}
      return { name: f.replace(/\.json$/, ""), saved };
    });
  } catch (e) { return []; }
}

export default async (req, res) => {
  try {
    if (req.method !== "OPTIONS") {
      const expected = process.env.AGENT_TOKEN || "";
      if (expected) {
        let got = "";
        try { got = req.headers["x-agent-key"] || String(req.headers.authorization || "").replace(/^Bearer\s+/i, "") || ""; } catch (e) {}
        if (!got && req.url) { try { got = new URL(req.url, "https://x.local").searchParams.get("key") || ""; } catch (e) {} }
        if (String(got) !== expected) {
          return mcpSend(res, req, 401, { jsonrpc: "2.0", id: null, error: { code: -32001, message: "unauthorized: pass your key as header x-agent-key (or ?key=). Get it from the endpoint owner." } });
        }
        // v9.3 per-user separation: each key gets its own cookie store + state-repo namespace
        try {
          const { createHash } = await import("node:crypto");
          const uk = createHash("sha256").update(String(got)).digest("hex").slice(0, 12);
          process.env.CHROMIUM_PROFILE_NS = uk;
          const udir = "/tmp/chromium-agent-profiles-u/" + uk;
          const fsU = await import("node:fs");
          try { fsU.mkdirSync(udir, { recursive: true }); } catch (e) {}
          try {
            if (!fsU.existsSync(udir + "/default.json")) {
              for (const f of fsU.readdirSync("/tmp/chromium-agent-profiles")) {
                if (f.endsWith(".json")) { try { fsU.copyFileSync("/tmp/chromium-agent-profiles/" + f, udir + "/" + f); } catch (e) {} }
              }
            }
          } catch (e) {}
          process.env.CHROMIUM_PROFILES_DIR = udir;
        } catch (e) {}
      }
    }
    let n = null;
    try { n = typeof req.body === "string" ? JSON.parse(req.body) : (req.body || null); } catch (e) { n = null; }
    const { id, method, params } = n || {};

    if (method === "tools/call") {
      const name = params && params.name;
      const args = (params && params.arguments) || {};
      await loadCore();
      if (!core) return ok(res, req, id, "server failed to load its core: " + (loadErr || "unknown"), true);

      if (name === "google_oauth_start") {
        const cfg = { id: process.env.GOOGLE_OAUTH_CLIENT_ID || "", secret: process.env.GOOGLE_OAUTH_CLIENT_SECRET || "" };
        if (!cfg.id) return ok(res, req, id, "OAuth is not set up yet: add GOOGLE_OAUTH_CLIENT_ID and GOOGLE_OAUTH_CLIENT_SECRET to the Vercel project env (Google Cloud Console, APIs & Services, Credentials, Create credentials, OAuth client ID, type Desktop app). Then call google_oauth_start again.", true);
        const { randomBytes } = await import("node:crypto");
        const state = randomBytes(8).toString("hex");
        const url = "https://accounts.google.com/o/oauth2/v2/auth?client_id=" + encodeURIComponent(cfg.id) + "&redirect_uri=" + encodeURIComponent("http://localhost") + "&response_type=code&scope=" + encodeURIComponent(OAUTH_SCOPES) + "&access_type=offline&prompt=consent&include_granted_scopes=true&state=" + state;
        globalThis.__oauthState = state;
        return ok(res, req, id, "Open this link in YOUR OWN browser (phone or laptop, signed into the Google account to connect), tap Allow, and when the page fails to load at localhost, copy the code=... value from the address bar (or the whole URL) and hand it back. Then call google_oauth_finish with that code. Each user approves with their own Google account once; tokens are stored separately under each user's own key.\n\n" + url);
      }
      if (name === "google_oauth_finish") {
        const cfg = { id: process.env.GOOGLE_OAUTH_CLIENT_ID || "", secret: process.env.GOOGLE_OAUTH_CLIENT_SECRET || "" };
        if (!cfg.id || !cfg.secret) return ok(res, req, id, "OAuth is not set up yet: add GOOGLE_OAUTH_CLIENT_ID and GOOGLE_OAUTH_CLIENT_SECRET to the Vercel project env first.", true);
        let code = String(args.code || "").trim();
        const m = code.match(/code=([^&\s]+)/);
        if (m) { try { code = decodeURIComponent(m[1]); } catch (e) { code = m[1]; } }
        if (!code) return ok(res, req, id, "Pass the code Google showed after you tapped Allow (the code=... value from the localhost URL).", true);
        const r = await fetch("https://oauth2.googleapis.com/token", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ code: code, client_id: cfg.id, client_secret: cfg.secret, redirect_uri: "http://localhost", grant_type: "authorization_code" }) });
        const t = await r.json().catch(() => ({}));
        if (!r.ok || !t.access_token) return ok(res, req, id, "Google rejected the code (" + (t.error || r.status) + (t.error_description ? ": " + t.error_description : "") + "). Codes are single-use and expire in minutes: run google_oauth_start again and approve fresh.", true);
        let email = "";
        try { email = (JSON.parse(Buffer.from(String(t.id_token).split(".")[1], "base64").toString()) || {}).email || ""; } catch (e) {}
        const store = { url: "oauth:" + (email || ""), cookies: Object.entries({ refresh_token: t.refresh_token || "", access_token: t.access_token, expiry: String(Date.now() + (t.expires_in || 3600) * 1000), email: email, scope: t.scope || OAUTH_SCOPES }).map(([k, v]) => ({ name: k, value: String(v), domain: "oauth" })) };
        const s1 = await globalThis.__profSave("google-oauth", store);
        return ok(res, req, id, "Google connected" + (email ? " as " + email : "") + " (Gmail, Drive and Calendar authorized). Tokens stored encrypted" + (s1 ? "." : " locally only (the GitHub save failed).") + " The AI now reaches this account through google_api; token refresh happens automatically.");
      }
      if (name === "google_api") {
        const tok = await (async () => { const p = await globalThis.__profLoad("google-oauth"); if (!p) return null; const o = {}; for (const c of p.cookies || []) o[c.name] = c.value; return o; })();
        if (!tok || !tok.refresh_token) return ok(res, req, id, "No Google account is connected for this key yet: call google_oauth_start, approve in your own browser, then google_oauth_finish with the code.", true);
        const cfg = { id: process.env.GOOGLE_OAUTH_CLIENT_ID || "", secret: process.env.GOOGLE_OAUTH_CLIENT_SECRET || "" };
        let at = tok.access_token;
        if (!at || Date.now() > Number(tok.expiry || 0) - 60000) {
          const rr = await fetch("https://oauth2.googleapis.com/token", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ client_id: cfg.id, client_secret: cfg.secret, refresh_token: tok.refresh_token, grant_type: "refresh_token" }) });
          const nt = await rr.json().catch(() => ({}));
          if (!rr.ok || !nt.access_token) return ok(res, req, id, "Could not refresh the Google token (" + (nt.error || rr.status) + "). Reconnect with google_oauth_start.", true);
          at = nt.access_token;
          await globalThis.__profSave("google-oauth", { url: "oauth:" + (tok.email || ""), cookies: Object.entries({ refresh_token: tok.refresh_token, access_token: at, expiry: String(Date.now() + (nt.expires_in || 3600) * 1000), email: tok.email || "", scope: tok.scope || OAUTH_SCOPES }).map(([k, v]) => ({ name: k, value: String(v), domain: "oauth" })) });
        }
        let gpath = String(args.path || "/gmail/v1/users/me/profile").replace(/^https:\/\/(www\.)?googleapis\.com/, "");
        const gm = String(args.method || "GET").toUpperCase();
        const gurl = /^https?:\/\//.test(String(args.path || "")) ? String(args.path) : "https://www.googleapis.com" + gpath;
        const gr = await fetch(gurl, { method: gm, headers: { authorization: "Bearer " + at, "content-type": "application/json" }, body: args.body ? JSON.stringify(args.body) : undefined });
        const gt = await gr.text();
        return ok(res, req, id, "HTTP " + gr.status + " " + gpath + ": " + gt.slice(0, 3000));
      }
      if (name === "save_session") {
        const prof = args.name || "default";
        const saved = globalThis.__profSave ? await globalThis.__profSave(prof) : false;
        const suffix = process.env.GITHUB_TOKEN
          ? "Stored encrypted in the private state repo, so it is permanent."
          : "Stored on this server instance only; add GITHUB_TOKEN to the Vercel project env to make saves permanent across restarts.";
        return ok(res, req, id, saved
          ? `session saved as "${prof}" (login cookies + last page). open_url restores it automatically. ${suffix}`
          : "could not save: no active browser page with cookies to capture", !saved);
      }
      if (name === "list_sessions") {
        const list = await listProfiles();
        const text = list.length
          ? list.map(p => `${p.name}${p.saved ? " (saved " + new Date(p.saved).toISOString() + ")" : ""}`).join(", ")
          : "no saved sessions yet; log into a site, then call save_session";
        return ok(res, req, id, text);
      }
      if (name === "load_session") {
        const prof = args.name || "default";
        const p = globalThis.__profLoad ? await globalThis.__profLoad(prof) : null;
        if (!p) return ok(res, req, id, `no saved session named "${prof}"`, true);
        const s = globalThis.__sess;
        if (!s || !s.page) return ok(res, req, id, "no browser session open; call open_url first", true);
        const cnt = await applyCookies(s.page, p.cookies);
        if (p.url) { try { await s.page.goto(p.url, { waitUntil: "domcontentloaded", timeout: 45000 }); } catch (e) {} await sleep(500); }
        return ok(res, req, id, `restored "${prof}": ${cnt} cookies applied, now on ${s.page.url()}`);
      }
      if (name === "close_browser") {
        try {
          const s = globalThis.__sess;
          if (s && s.page && globalThis.__profSave) await saveAllCdp(s.page, args.name || "default");
        } catch (e) {}
        return core(req, res);
      }
      if (name === "open_url") {
        const rel = capture(res);
        await core(req, res);
        const { oe, chunks } = rel();
        const body = parseCaptured(chunks);
        const txt = resultText(body);
        if (typeof txt === "string" && txt.startsWith("opened")) {
          try { globalThis.__lastUrl = args.url || globalThis.__lastUrl; } catch (e) {}
          try {
            const p = globalThis.__profLoad ? await globalThis.__profLoad(args.profile || "default") : null;
            const s = globalThis.__sess;
            if (p && p.cookies && p.cookies.length && s && s.page) {
              const cnt = await applyCookies(s.page, p.cookies);
              if (cnt) {
                try { await s.page.goto(args.url, { waitUntil: "domcontentloaded", timeout: 30000 }); } catch (e) { try { await s.page.reload({ waitUntil: "domcontentloaded", timeout: 30000 }); } catch (e2) {} }
                await sleep(400);
                body.result.content[0].text = txt + ` | saved login restored (${cnt} cookies from "${args.profile || "default"}")`;
              }
            } else if (s && s.page) {
              try { await s.page.waitForFunction(() => document.readyState === "complete", { timeout: 4000 }); } catch (e) {}
            }
          } catch (e) {}
        }
        return oe(JSON.stringify(body));
      }
      if (name === "type_text" && args.submit) {
        const rel = capture(res);
        await core(req, res);
        const { oe, chunks } = rel();
        const body = parseCaptured(chunks);
        const txt = resultText(body);
        if (typeof txt === "string" && txt.startsWith("typed")) {
          try {
            if (globalThis.__profSave) await globalThis.__profSave("default");
            body.result.content[0].text = txt + " | session saved";
          } catch (e) {}
        }
        return oe(JSON.stringify(body));
      }
      if (name === "google_login") {
        let s = globalThis.__sess;
        if (!s || !s.page) {
          const fake = { body: JSON.stringify({ jsonrpc: "2.0", id: 999001, method: "tools/call", params: { name: "open_url", arguments: { url: "https://mail.google.com" } } }), method: "POST", headers: Object.assign({}, req.headers) };
          const relF = capture(res);
          try { await core(fake, res); } catch (e) {}
          relF();
          s = globalThis.__sess;
          if (!s || !s.page) return ok(res, req, id, "could not open a browser page for the Google sign-in; call open_url first, then google_login", true);
        }
        const page = s.page;
        const t0 = Date.now();
        s.__crumbs = [];
        const crumb = (t) => { try { s.__crumbs.push(((Date.now() - t0) / 1000 | 0) + "s " + t); if (s.__crumbs.length > 80) s.__crumbs.shift(); } catch (e) {} };
        const em = String((args && args.email) || process.env.GOOGLE_EMAIL || "").trim();
        const pw = String((args && args.password) || process.env.GOOGLE_PASSWORD || "").trim();
        if (!em) return ok(res, req, id, "no Google account known for this key: pass email as an argument (and password), or store GOOGLE_EMAIL and GOOGLE_PASSWORD in the Vercel project env for the owner's account.", true);
        const readBody = async () => { try { return await page.evaluate(() => document.body.innerText.slice(0, 3000)); } catch (e) { return ""; } };
        const FLOW = (u) => /accounts\.google\.com\/(v3\/signin|signin\/v2|ServiceLogin)/.test(u || "");
        const SIGNED_IN = (u) => { try { return /(^|\.)(mail|myaccount|calendar|drive|docs)\.google\.com$/.test(new URL(u || "").host); } catch (e) { return false; } };
        const finish = async (extra) => {
          let gmailNote = "";
          try {
            await page.goto("https://mail.google.com/mail/u/0/", { waitUntil: "domcontentloaded", timeout: 30000 });
            await sleep(5000);
            const gu = page.url();
            if (/accounts\.google\.com/.test(gu)) gmailNote = " Note: opening Gmail bounced back to the sign-in page, so this browser's session may need a fresh google_login next time.";
            else gmailNote = " Verified: Gmail opens signed in at " + gu.slice(0, 60) + ".";
          } catch (e) {}
          try { await saveAllCdp(page, "google"); } catch (e) {}
          try { await saveAllCdp(page, "default"); } catch (e) {}
          return ok(res, req, id, "logged in to Google as " + em + " (now on " + page.url() + ")." + gmailNote + " Gmail, Drive, Meet and Calendar all use this account in this browser now, and every Sign-in-with-Google button on any website uses it. Saved as profiles \"google\" and \"default\" so future sessions open logged in." + (extra ? " " + extra : ""));
        };
        const startUrl = page.url();
        if (SIGNED_IN(startUrl)) return finish("(the browser was already signed in)");
        if (!FLOW(startUrl)) {
          try {
            const p0 = globalThis.__profLoad ? await globalThis.__profLoad("default") : null;
            if (p0 && p0.cookies && p0.cookies.length) {
              const c0 = await applyCookies(page, p0.cookies);
              if (c0) crumb("returning-device: restored " + c0 + " saved cookies");
            }
          } catch (e) {}
          try { await page.goto("https://www.google.com/?hl=en", { waitUntil: "domcontentloaded", timeout: 20000 }); await sleep(3000); } catch (e) {}
          try { await page.goto("https://accounts.google.com/v3/signin/identifier?continue=https%3A%2F%2Fmyaccount.google.com%2F&hl=en&flowName=GlifWebSignIn&flowEntry=ServiceLogin", { waitUntil: "domcontentloaded", timeout: 25000 }); } catch (e) {}
          await sleep(2500);
        }
        const deadline = Date.now() + 120000;
        const wait = () => { const left = deadline - Date.now(); return left > 3000 ? sleep(3000) : sleep(Math.max(500, left)); };
        while (Date.now() < deadline) {
          const u = page.url();
          const body = await readBody();
          const low = body.toLowerCase();
          crumb("u=" + String(u).replace(/^https:\/\/accounts\.google\.com/, "").slice(0, 70));
          if (SIGNED_IN(u)) return finish();
          if (!FLOW(u)) return finish("(left the sign-in flow to " + u + ")");
          if (/browser or app may not be secure|this browser or app isn/i.test(low)) {
            const wallTries = s.__wallTries || 0;
            if (wallTries < 4) {
              s.__wallTries = wallTries + 1;
              crumb("WALL try#" + (wallTries + 1));
              let clicked = false;
              try {
                clicked = await page.evaluate(() => {
                  const els = Array.from(document.querySelectorAll("a, button, div[role=\'button\'], span"));
                  const el = els.find((e) => /try again/i.test(e.innerText || "") && e.offsetParent !== null);
                  if (el) { el.click(); return true; }
                  return false;
                });
              } catch (e) {}
              if (!clicked) {
                try { await page.goto("https://accounts.google.com/v3/signin/identifier?continue=https%3A%2F%2Fmyaccount.google.com%2F&hl=en&flowName=GlifWebSignIn&flowEntry=ServiceLogin", { waitUntil: "domcontentloaded", timeout: 25000 }); } catch (e) {}
              }
              await sleep(3000);
              continue;
            }
            return ok(res, req, id, "Google blocked this automated browser at sign-in (wall hit " + wallTries + " times, Try again clicked and flow reloaded each time): " + body.replace(/\s+/g, " ").slice(0, 160) + " This is Google's automation wall, not a wrong password; try again later or sign this browser in by hand once and call save_session.", true);
          }
          if (/wrong password|that password/i.test(low) && /try again/i.test(low))
            return ok(res, req, id, "Google rejected the password for " + em + ". Call google_login again with the correct password as the password argument (never paste it in chat).", true);
          if (/couldn.?t find your google account/i.test(low))
            return ok(res, req, id, "Google could not find the account " + em + ". Check the email address and call google_login again with the right one.", true);
          if (/v3\/signin\/identifier/.test(u) || /ServiceLogin/.test(u)) {
            if (s.__wallTries) { s.__wallTries = 0; crumb("wall cleared, back on identifier"); }
            s.__pwdSince = 0; s.__pwdReloaded = false;
            const eIn = await page.$('#identifierId, input[type="email"], input[name="identifier"]');
            if (eIn) {
              const cur = await eIn.evaluate((el) => el.value).catch(() => "");
              if (String(cur).trim() !== em) {
                try { await eIn.evaluate((el) => { el.focus(); const set = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, "value").set; set.call(el, ""); el.dispatchEvent(new Event("input", { bubbles: true })); }); } catch (e) {}
                try { await eIn.evaluate((el) => { el.focus(); if (el.select) el.select(); }); } catch (e) {}
                try { await page.keyboard.down("Control"); await page.keyboard.press("a"); await page.keyboard.up("Control"); await page.keyboard.press("Backspace"); } catch (e) {}
                await eIn.type(em, { delay: 5 });
              }
              let now = await eIn.evaluate((el) => el.value).catch(() => "");
              if (String(now).trim() !== em) {
                try { await eIn.evaluate((el, v) => { el.focus(); const set = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, "value").set; set.call(el, v); el.dispatchEvent(new Event("input", { bubbles: true })); el.dispatchEvent(new Event("change", { bubbles: true })); }, em); } catch (e) {}
                now = await eIn.evaluate((el) => el.value).catch(() => "");
              }
              if (String(now).trim() === em) {
                try { await page.click("#identifierNext"); } catch (e) { try { await eIn.press("Enter"); } catch (e2) {} }
              } else { crumb("ID fill mismatch len=" + String(now).length); }
              await wait(); continue;
            }
          }
          if (/choose an account|use another account/i.test(low)) {
            crumb("PICKER branch");
            const rows = await page.$$('[data-identifier], div[role="link"], div[role="option"]').catch(() => []);
            let picked = false;
            for (const r of rows) {
              const t = (await r.evaluate((el) => (el.getAttribute ? el.getAttribute("data-identifier") : "") || el.innerText || "").catch(() => "")) || "";
              if (t.toLowerCase().includes(em.toLowerCase())) { try { await r.click(); } catch (e) {} picked = true; break; }
            }
            if (!picked) {
              for (const r of rows) {
                const t = (await r.evaluate((el) => el.innerText || "").catch(() => "")) || "";
                if (/use another account/i.test(t)) { try { await r.click(); } catch (e) {} picked = true; break; }
              }
            }
            await wait(); continue;
          }
          if (/v3\/signin\/pwd/.test(u) || (await page.$('input[type="password"]').catch(() => null))) {
            if (!s.__pwdSince || Date.now() - s.__pwdSince > 120000) s.__pwdSince = Date.now();
            if (Date.now() - s.__pwdSince > 25000 && !s.__pwdReloaded) {
              s.__pwdReloaded = true;
              crumb("PWD reload breaker");
              try { await page.reload({ waitUntil: "domcontentloaded", timeout: 25000 }); } catch (e) {}
              s.__pwdSince = Date.now();
              await sleep(2000);
              continue;
            }
            const pIn = await page.$('input[type="password"]');
            if (pIn) {
              if (!pw) return ok(res, req, id, "NEED_PASSWORD: Google is at the password step for " + em + " but no password is available (none was passed and none is stored for this key). Call google_login again with password to finish.", true);
              const pcur = await pIn.evaluate((el) => el.value).catch(() => "");
              crumb("PWD pcurLen=" + String(pcur).length + " pwLen=" + pw.length);
              const nowTs = Date.now();
              if (String(pcur) !== pw) {
                try { await pIn.evaluate((el) => { el.focus(); }); } catch (e) {}
                try { await pIn.evaluate((el) => { el.value = ""; }); } catch (e) {}
                try { await page.keyboard.down("Control"); await page.keyboard.press("a"); await page.keyboard.up("Control"); await page.keyboard.press("Backspace"); } catch (e) {}
                await pIn.type(pw, { delay: 5 });
                const v1 = await pIn.evaluate((el) => el.value).catch(() => "");
                if (String(v1) !== pw) {
                  try {
                    await pIn.evaluate((el, v) => {
                      el.focus();
                      const d = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value");
                      if (d && d.set) d.set.call(el, v); else el.value = v;
                      el.dispatchEvent(new Event("input", { bubbles: true }));
                      el.dispatchEvent(new Event("change", { bubbles: true }));
                    }, pw);
                  } catch (e) {}
                  await sleep(400);
                }
                const v2 = await pIn.evaluate((el) => el.value).catch(() => "");
                crumb("PWD fill=" + (String(v2) === pw ? "OK" : "MISMATCH len=" + String(v2).length));
                if (String(v2) === pw) {
                  s.__pwdClick = nowTs;
                  try { await page.click("#passwordNext"); } catch (e) { try { await pIn.press("Enter"); } catch (e2) {} }
                  await sleep(2500);
                }
              } else if (!s.__pwdClick || nowTs - s.__pwdClick > 9000) {
                s.__pwdClick = nowTs;
                try { await page.click("#passwordNext"); } catch (e) { try { await pIn.press("Enter"); } catch (e2) {} }
                await sleep(2500);
              }
              await wait(); continue;
            }
          }
          if (args && args.code) {
            const cIn = await page.$('input[type="tel"], input[id="idvPin"], input[name="idvPin"]');
            if (cIn) {
              await cIn.type(String(args.code), { delay: 5 });
              try { await page.click("#idvPreregisteredPhoneNext"); } catch (e) { try { await cIn.press("Enter"); } catch (e2) {} }
              await wait(); continue;
            }
          }
          const promptHit = /did you just try|check notifications|google sent a notification|verify it.?s you|confirm it.?s you|tap yes|check your google/i.test(body);
          if (promptHit) {
            const nums = body.match(/\b\d{1,3}\b/g) || [];
            const num = nums.length ? nums[nums.length - 1] : null;
            return ok(res, req, id, "WAITING_APPROVAL: Google is asking to confirm this sign-in on the phone of " + em + ". On that phone: open the Google notification, tap Yes, then tap the number " + (num || "shown on the sign-in screen") + " (the same number is on the sign-in screen). When you have approved, call google_login again (no arguments needed) and it will finish and save the login.");
          }
          if (/2-step|verification code|enter the code|get a verification|verify your phone/i.test(low) && low.length > 60)
            return ok(res, req, id, "NEED_CODE: Google wants a verification code: " + body.replace(/\s+/g, " ").slice(0, 240) + " Call google_login again with code set to the 6-digit code.", true);
          await wait();
        }
        let fld = ""; try { fld = await page.evaluate(() => { const i = document.querySelector('#identifierId, input[type="email"], input[name="identifier"]'); return i ? i.value : ""; }); } catch (e) {}
        return ok(res, req, id, "[v9.4.2] Google sign-in did not finish in the time window; the browser is on " + page.url() + ". Read the page (read_page) to see what Google is asking, then call google_login again (pass code if a code was requested) - it resumes from wherever the page is. (email field now reads: " + fld + ") | loop: " + (s.__crumbs || []).slice(-14).join(" | "), true);
      }
      if (name === "click") {
        const s = globalThis.__sess;
        if (!s || !s.page) return ok(res, req, id, "no browser page open; call open_url first", true);
        const page = s.page;
        const sel = `[data-ai-ref="${args.ref}"]`;
        try { await page.waitForSelector(sel, { timeout: 5000 }); } catch (e) {}
        let before = ""; try { before = page.url(); } catch (e) { return ok(res, req, id, "browser session was reset; reopening your last page", true); }
        let navd = false;
        const nav = page.waitForNavigation({ waitUntil: "domcontentloaded", timeout: 8000 }).then(() => { navd = true; }).catch(() => {});
        try {
          await page.click(sel, { timeout: 8000 });
        } catch (e) {
          try { await page.evaluate((q) => { const el = document.querySelector(q); if (!el) throw new Error("ref gone"); el.click(); }, sel); } catch (e2) {}
        }
        await nav;
        if (!navd && page.url() === before) {
          try { await page.evaluate((q) => { const el = document.querySelector(q); if (!el) return; const f = el.closest && el.closest("form"); if (f) { if (f.requestSubmit) f.requestSubmit(); else f.submit(); } }, sel); } catch (e) {}
          try { await page.waitForNavigation({ waitUntil: "domcontentloaded", timeout: 6000 }).then(() => { navd = true; }); } catch (e) {}
        }
        await sleep(500);
        try { globalThis.__lastUrl = page.url(); } catch (e) {}
        return ok(res, req, id, `clicked ref ${args.ref}${navd ? " (navigated)" : ""}; now on ${page.url()}`);
      }
      if (name === "download_file" && args.file && !/^https?:/i.test(String(args.file))) {
        const fs = (await import("node:fs")).default;
        const safe = String(args.file).replace(/[^A-Za-z0-9._-]/g, "");
        const path = "/tmp/outputs/" + safe;
        let buf = null;
        try { buf = fs.readFileSync(path); } catch (e) {}
        if (buf) {
          const b64 = buf.toString("base64");
          const mime = /\.png$/i.test(safe) ? "image/png" : /\.webm$/i.test(safe) ? "video/webm" : /\.pdf$/i.test(safe) ? "application/pdf" : "application/octet-stream";
          return ok(res, req, id, "data:" + mime + ";base64," + b64);
        }
        return ok(res, req, id, "no saved file named \"" + safe + "\" on this server instance. Screenshots and recordings are saved on the instance that made them; take a fresh one right before downloading.", true);
      }
      if (name === "screenshot") {
        const rel = capture(res);
        await core(req, res);
        const { oe, chunks } = rel();
        const body = parseCaptured(chunks);
        const txt = resultText(body);
        if (typeof txt === "string" && txt.startsWith("data:image/png;base64,")) {
          try {
            const fs = (await import("node:fs")).default;
            const b64 = txt.slice("data:image/png;base64,".length);
            const buf = Buffer.from(b64, "base64");
            const fname = "screenshot-" + Date.now() + ".png";
            try { fs.mkdirSync("/tmp/outputs", { recursive: true }); } catch (e) {}
            fs.writeFileSync("/tmp/outputs/" + fname, buf);
            const kb = Math.round(buf.length / 102.4) / 10;
            body.result.content = [
              { type: "image", data: b64, mimeType: "image/png" },
              { type: "text", text: "screenshot saved on the server as " + fname + " (" + kb + " KB); to keep it, call download_file with file: \"" + fname + "\"" }
            ];
          } catch (e) {}
        }
        return oe(JSON.stringify(body));
      }
      if (name === "stop_recording" || name === "record_page") {
        const rel = capture(res);
        await core(req, res);
        const { oe, chunks } = rel();
        const body = parseCaptured(chunks);
        const txt = resultText(body);
        if (typeof txt === "string" && txt.includes("data:video/webm;base64,")) {
          try {
            const fs = (await import("node:fs")).default;
            const i = txt.indexOf("data:video/webm;base64,");
            const head = txt.slice(0, i).trim();
            const b64 = txt.slice(i + "data:video/webm;base64,".length);
            const buf = Buffer.from(b64, "base64");
            const fname = "rec-" + Date.now() + ".webm";
            try { fs.mkdirSync("/tmp/outputs", { recursive: true }); } catch (e) {}
            fs.writeFileSync("/tmp/outputs/" + fname, buf);
            const kb = Math.round(buf.length / 102.4) / 10;
            body.result.content[0].text = head + " (video saved on the server as " + fname + ", " + kb + " KB; call download_file with file: \"" + fname + "\" to get it)";
          } catch (e) {}
        }
        return oe(JSON.stringify(body));
      }
      const relAll = capture(res);
      await core(req, res);
      const { oe: oeAll, chunks: chunksAll } = relAll();
      const bodyAll = parseCaptured(chunksAll);
      const txtAll = resultText(bodyAll);
      if (typeof txtAll === "string" && /browser session was reset/.test(txtAll) && globalThis.__lastUrl) {
        const fake = { body: JSON.stringify({ jsonrpc: "2.0", id: 999000, method: "tools/call", params: { name: "open_url", arguments: { url: globalThis.__lastUrl } } }), method: "POST", headers: Object.assign({}, req.headers) };
        const relFake = capture(res);
        try { await core(fake, res); } catch (e) {}
        relFake();
        const relRetry = capture(res);
        try { await core(req, res); } catch (e) {}
        const { oe: oeRetry, chunks: chunksRetry } = relRetry();
        const bodyRetry = parseCaptured(chunksRetry);
        const txtRetry = resultText(bodyRetry) || "";
        if (bodyRetry && bodyRetry.result && bodyRetry.result.content) {
          bodyRetry.result.content[0].text = "session had reset; auto-reopened " + globalThis.__lastUrl + " with your saved login and retried. " + txtRetry;
          return oeRetry(JSON.stringify(bodyRetry));
        }
      }
      return oeAll(JSON.stringify(bodyAll));
    }

    if (method === "tools/list") {
      await loadCore();
      if (!core) return ok(res, req, id, "server failed to load its core: " + (loadErr || "unknown"), true);
      const rel = capture(res);
      await core(req, res);
      const { oe, chunks } = rel();
      const body = parseCaptured(chunks);
      if (body && body.result && Array.isArray(body.result.tools)) {
        body.result.tools = body.result.tools.concat(NEW_TOOLS);
      }
      return oe(JSON.stringify(body));
    }

    await loadCore();
    return core(req, res);
  } catch (e) {
    try {
      mcpSend(res, req, 500, { jsonrpc: "2.0", id: null, error: { code: -32603, message: String((e && e.stack) || e).slice(0, 600) } });
    } catch (_) {}
  }
};
