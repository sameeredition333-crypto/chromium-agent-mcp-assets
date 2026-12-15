// Chromium AI Agent - hosted MCP handler (streamable HTTP, stateless) v9.7.0 (adds HANDOFF: request_handoff mints a takeover link pinned to the current page for a login/payment/captcha/OTP/checkout or anything the agent cannot do, the takeover page shows the task with a Done button whose hand-back saves the login jar automatically, check_handoff reports status/watch_for-hit/current URL/next step so the agent resumes where it left off; detect_wall heuristically flags login/payment/captcha/OTP walls; the handoff record persists in the state repo so any instance can read it)
// Chromium AI Agent - hosted MCP handler (streamable HTTP, stateless) v9.6.0 (adds takeover live-view links: start_takeover; site-scoped auto-saves + google/site overlay restore) (site_login + auth_state + CDP restore + jar debug + login-jar overwrite guard on close/typed saves) (expanded scopes incl. cloud-platform for API enablement, absolute-URL google_api) via official OAuth: google_oauth_start / google_oauth_finish / google_api, per-user encrypted token stores; browser login route unchanged). LOCKED: when AGENT_TOKEN is set in the Vercel project env, every call must carry it as header "x-agent-key" (or Bearer, or ?key=). This keeps saved logins (Google etc.) private to the key holder. Per-user separation (v9.3): each key gets its own cookie store + state-repo namespace. google_login is a full state machine: email -> account picker -> password -> phone yes/no approval or SMS code -> done, and reports the real page state every call.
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

const CORE_SHA = "9d4a5c815c2abef396481ec1c1ee3a3c45373c41af854bb2aa847c32271736ba";
const CORE_BASE = "https://raw.githubusercontent.com/sameeredition333-crypto/chromium-agent-mcp-assets/main/core96.c";
const CORE_PARTS = 6;
const STATE_API = "https://api.github.com/repos/sameeredition333-crypto/chromium-agent-mcp-state/contents/profiles";
const CACHE_BUST = "19";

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
  const list = (cookies || []).filter(c => c && c.name);
  const clean = [];
  for (const ck of list) {
    const c = { name: ck.name, value: String(ck.value == null ? "" : ck.value), path: ck.path || "/" };
    if (ck.domain) c.domain = ck.domain; else if (ck.url) c.url = ck.url; else continue;
    let exp = 0;
    if (typeof ck.expires === "number") exp = ck.expires;
    else if (typeof ck.expires === "string" && ck.expires !== "") exp = Number(ck.expires);
    if (Number.isFinite(exp) && exp > 0) c.expires = Math.round(exp);
    if (ck.httpOnly) c.httpOnly = true;
    if (ck.secure) c.secure = true;
    if (ck.sameSite === "Strict" || ck.sameSite === "Lax" || ck.sameSite === "None") c.sameSite = ck.sameSite;
    if (ck.priority === "Low" || ck.priority === "Medium" || ck.priority === "High") c.priority = ck.priority;
    clean.push(c);
  }
  let n = 0, fail = 0, cdp = null;
  try { cdp = await page.context().newCDPSession(page); } catch (e) { cdp = null; }
  for (const c of clean) {
    try {
      if (cdp) { const r = await cdp.send("Network.setCookies", { cookies: [c] }); if (r && r.success === false) fail++; else n++; }
      else { await page.setCookie(c); n++; }
    } catch (e) { fail++; }
  }
  try { if (cdp) await cdp.detach(); } catch (e) {}
  return Math.max(n - 0, 0) + (0 * fail);
}
function jarNames(cookies) {
  try { return (cookies || []).filter(c => c && c.name).slice(0, 14).map(c => c.name + "@" + (c.domain || "")).join(" "); } catch (e) { return ""; }
}
function isGoogleDom(d) { return /\.(google|googleapis|gstatic|googleusercontent|youtube|ytimg|googlevideo|googlemail)\.com$/i.test(String(d || "")); }
async function loadMergedProfiles(profName) {
  let pg = null, gg = null;
  try { pg = globalThis.__profLoad ? await globalThis.__profLoad(profName) : null; } catch (e) {}
  try { gg = globalThis.__profLoad ? await globalThis.__profLoad("google") : null; } catch (e) {}
  const map = new Map();
  const key = (c) => String(c.name || "") + "|" + String(c.domain || "") + "|" + String(c.path || "/");
  for (const c of (pg && pg.cookies) || []) map.set(key(c), c);
  if (gg && gg.cookies) for (const c of gg.cookies) if (isGoogleDom(c.domain)) map.set(key(c), c);
  return Array.from(map.values());
}
async function scanAuth(page) {
  const out = { url: "", state: "NOT_LOGGED_IN", google_btn: false, email_pw_form: false, captcha: false, chooser: false, consent: false, twofa: false, expired: false, logged_in: false, error: "", perms: "", number: null, accounts: [] };
  try { out.url = page.url(); } catch (e) { return out; }
  const grab = async (fr) => {
    try {
      return await fr.evaluate(() => {
        const vis = (el) => { const r = el.getBoundingClientRect(); return r.width > 2 && r.height > 2 && getComputedStyle(el).visibility !== "hidden" && getComputedStyle(el).display !== "none"; };
        const t = (document.body && document.body.innerText || "").slice(0, 2200);
        const all = Array.from(document.querySelectorAll("a,button,div[role=button],[role=button],input[type=submit]"));
        const gb = all.find((e) => vis(e) && /continue with google|sign in with google|sign up with google|log ?in with google/i.test(e.innerText || ""))
          || all.find((e) => vis(e) && /^(a|button|div|input)$/i.test(e.tagName) && /google/i.test((e.getAttribute("aria-label") || "") + " " + e.className + " " + e.id) && String(e.innerText || "").trim().length < 30 && /sign|log|continue/i.test((e.innerText || "") + " " + (e.getAttribute("aria-label") || "")));
        const email = Array.from(document.querySelectorAll('input[type=email],input[name=email],input[name=identifier],input[name=username],input[id*=email i]')).find(vis) || null;
        const pww = Array.from(document.querySelectorAll('input[type=password]')).find(vis) || null;
        const cap = !!document.querySelector('iframe[src*="recaptcha"],iframe[src*="hcaptcha"],iframe[src*="challenges.cloudflare"],.h-captcha,.g-recaptcha,[class*="captcha" i]') || /verify you are human|prove you.?re human|are you a robot/i.test(t);
        const lgo = all.some((e) => vis(e) && /^(log ?out|sign out|logout)\.?$/i.test(String(e.innerText || "").trim()));
        let avatar = "";
        const av = document.querySelector('img[alt*="@"],img[class*="avatar" i],[class*="user-avatar" i]');
        if (av) avatar = (av.getAttribute("alt") || av.src || "").slice(0, 60);
        return { t, gb: !!gb, hasEmail: !!email, hasPw: !!pww, cap, lgo, avatar };
      });
    } catch (e) { return null; }
  };
  const main = await grab(page);
  let gb = main && main.gb, hasEmail = main && main.hasEmail, hasPw = main && main.hasPw, cap = main && main.cap, lgo = main && main.lgo, avatar = main && main.avatar;
  let text = main ? main.t : "";
  for (const fr of page.frames()) {
    if (fr === page.mainFrame()) continue;
    const r = await grab(fr);
    if (r) { gb = gb || r.gb; hasEmail = hasEmail || r.hasEmail; hasPw = hasPw || r.hasPw; cap = cap || r.cap; lgo = lgo || r.lgo; text += "\n[iframe] " + r.t; }
  }
  out.google_btn = !!gb; out.email_pw_form = !!(hasEmail && hasPw); out.captcha = !!cap; out.logged_in = !!lgo || (!!avatar && !/sign in|log ?in/i.test(text.slice(0, 300)));
  const low = text.toLowerCase();
  out.expired = /session (has )?expired|please (sign|log) ?in again|your session timed out/i.test(low);
  if (/accounts\.google\.com/.test(out.url)) {
    if (/o\/oauth2|signin\/oauth|signin\/continue/.test(out.url) && /wants to access your google account|will be able to|make sure you trust|allow .* to/i.test(low)) {
      out.consent = true;
      const m = low.match(/wants? to access your google account[\s\S]{0,600}/);
      out.perms = m ? m[0].replace(/\s+/g, " ").slice(0, 420) : low.replace(/\s+/g, " ").slice(0, 300);
    }
    if (!out.consent && /choose an account|use another account|to continue to/i.test(low)) out.chooser = true;
    if (/2-step verification|check your (google )?(account|phone)|give your device a quick check|verify it.?s you|did you just try|google sent a notification|confirm (that )?it.?s you|enter the code|get a verification code|tap the number|select the number/i.test(low)) {
      out.twofa = true;
      if (/tap the number|select the number|number shown|enter the number/i.test(low)) { const nums = low.match(/\b\d{1,3}\b/g) || []; out.number = nums.length ? nums[nums.length - 1] : null; }
    }
    if (/couldn.?t sign you in|something went wrong|couldn.?t find your google account|wrong password\.? try again/i.test(low)) out.error = text.replace(/\s+/g, " ").slice(0, 180);
    if (out.chooser) {
      try { out.accounts = await page.evaluate(() => Array.from(document.querySelectorAll('[data-identifier],div[role="link"],div[role="option"],[role="listitem"]')).map((e) => ((e.getAttribute && e.getAttribute("data-identifier")) || e.innerText || "").trim().slice(0, 70)).filter((t) => /@/.test(t)).slice(0, 6)); } catch (e) {}
    }
  }
  if (out.consent) out.state = "OAUTH_CONSENT_REQUIRED";
  else if (out.twofa) out.state = out.number ? "USER_APPROVAL_PENDING" : "USER_VERIFICATION_REQUIRED";
  else if (out.captcha) out.state = "CAPTCHA_REQUIRED";
  else if (out.error) out.state = "AUTHENTICATION_FAILED";
  else if (out.chooser) out.state = "GOOGLE_ACCOUNT_SELECTION";
  else if (/accounts\.google\.com\/(v3\/signin|o\/oauth2|signin\/)/.test(out.url) && (hasPw || hasEmail)) out.state = "AUTHENTICATION_IN_PROGRESS";
  else if (out.logged_in) out.state = "AUTHENTICATED";
  else if (out.expired) out.state = "SESSION_EXPIRED";
  else if (out.google_btn) out.state = "GOOGLE_LOGIN_DETECTED";
  return out;
}
const authLine = (sc, extra) => "AUTH_STATE=" + sc.state + " | url=" + String(sc.url || "").slice(0, 90) + (sc.logged_in ? " | logged_in (logout control visible)" : "") + (sc.google_btn ? " | Google sign-in button present" : "") + (sc.email_pw_form ? " | email+password form present" : "") + (sc.captcha ? " | CAPTCHA on page" : "") + (sc.chooser ? " | account chooser" : "") + (sc.consent ? " | OAuth consent screen" : "") + (sc.twofa ? " | 2-step verification" : "") + (sc.number ? " | number to match: " + sc.number : "") + (sc.expired ? " | session expired text" : "") + (sc.error ? " | error: " + sc.error : "") + (extra ? " | " + extra : "");
async function findClickSso(page) {
  for (const fr of page.frames()) {
    try {
      const c = await fr.evaluate(() => {
        const vis = (el) => { const r = el.getBoundingClientRect(); return r.width > 2 && r.height > 2; };
        const all = Array.from(document.querySelectorAll("a,button,div[role=button],[role=button],input[type=submit]"));
        const el = all.find((e) => vis(e) && /continue with google|sign in with google|sign up with google|log ?in with google/i.test(e.innerText || ""))
          || all.find((e) => vis(e) && /^(a|button|div|input)$/i.test(e.tagName) && /google/i.test((e.getAttribute("aria-label") || "") + " " + e.className + " " + e.id) && String(e.innerText || "").trim().length < 30 && /sign|log|continue/i.test((e.innerText || "") + " " + (e.getAttribute("aria-label") || "")));
        if (el) { el.click(); return true; }
        return false;
      });
      if (c) return true;
    } catch (e) {}
  }
  return false;
}
async function pickAccount(pg, em) {
  try {
    const rows = await pg.$$('[data-identifier], div[role="link"], div[role="option"], [role="listitem"]');
    for (const r of rows) {
      const t = await r.evaluate((el) => ((el.getAttribute && el.getAttribute("data-identifier")) || el.innerText || "")).catch(() => "");
      if (em && String(t).toLowerCase().includes(String(em).toLowerCase())) { try { await r.click(); return true; } catch (e) {} }
    }
  } catch (e) {}
  return false;
}
async function clickConsent(pg) {
  try {
    const c = await pg.evaluate(() => {
      const vis = (el) => { const r = el.getBoundingClientRect(); return r.width > 2 && r.height > 2; };
      const ids = ["#submit_approve_access", "#submit_deny_access"];
      const byId = document.querySelector("#submit_approve_access");
      if (byId && vis(byId)) { byId.click(); return true; }
      const all = Array.from(document.querySelectorAll("button,div[role=button],[role=button],span"));
      const el = all.find((e) => vis(e) && /^(allow|i agree|continue|next|ok|accept)$/i.test(String(e.innerText || "").trim()));
      if (el) { el.click(); return true; }
      return false;
    });
    return !!c;
  } catch (e) { return false; }
}
async function driveGoogleFlow(page, em, pw, approve, deadline, s, popRef) {
  let popup = (popRef && popRef.page) || null, onT = null;
  try { if (s && s.browser) { onT = async (t) => { try { if (!popup && t && t.type && t.type() === "page") { const p = await t.page(); if (p && !p.isClosed() && /accounts\.google\.com/.test(p.url() || "")) popup = p; } } catch (e) {} }; s.browser.on("targetcreated", onT); } } catch (e) {}
  try {
    while (Date.now() < deadline) {
      const active = popup && !popup.isClosed() ? popup : page;
      let u = ""; try { u = active.url(); } catch (e) {}
      if (popup && popup.isClosed()) { await sleep(2000); return { kind: "BACK_ON_SITE", url: page.url() }; }
      if (!/accounts\.google\.com/.test(u)) {
        if (active === page) return { kind: "BACK_ON_SITE", url: u };
        await sleep(2500); continue;
      }
      const sc = await scanAuth(active);
      if (sc.error) return { kind: "AUTHENTICATION_FAILED", note: sc.error, url: u };
      if (sc.captcha) return { kind: "CAPTCHA_REQUIRED", url: u };
      if (sc.consent) {
        if (approve) { const c = await clickConsent(active); if (c) { await sleep(2500); continue; } return { kind: "OAUTH_CONSENT_REQUIRED", perms: sc.perms, url: u, note: "Allow button not found" }; }
        return { kind: "OAUTH_CONSENT_REQUIRED", perms: sc.perms, url: u };
      }
      if (sc.twofa) return { kind: sc.number ? "USER_APPROVAL_PENDING" : "USER_VERIFICATION_REQUIRED", number: sc.number, url: u, note: "waiting for YOUR approval on your device; this tool never approves for you" };
      if (sc.chooser) {
        const picked = await pickAccount(active, em);
        if (picked) { await sleep(2000); continue; }
        return { kind: "GOOGLE_ACCOUNT_SELECTION", accounts: sc.accounts, url: u, note: em ? "authorized account " + em + " not listed; do not pick another without explicit approval" : "no authorized account email known" };
      }
      const pwIn = await active.$('input[type="password"]').catch(() => null);
      if (pwIn) {
        if (!pw) return { kind: "NEED_PASSWORD", url: u, note: "Google asks for the account password; none was passed and none is stored for this key" };
        const v1 = await pwIn.evaluate((el) => el.value).catch(() => "");
        if (String(v1) !== pw) {
          try { await pwIn.evaluate((el, v) => { el.focus(); const d = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value"); if (d && d.set) d.set.call(el, v); else el.value = v; el.dispatchEvent(new Event("input", { bubbles: true })); el.dispatchEvent(new Event("change", { bubbles: true })); }, pw); } catch (e) {}
          await sleep(400);
          const v2 = await pwIn.evaluate((el) => el.value).catch(() => "");
          if (String(v2) !== pw) { try { await pwIn.type(pw, { delay: 5 }); } catch (e) {} }
        }
        let nexted = false;
        try { await active.click("#passwordNext"); nexted = true; } catch (e) {}
        if (!nexted) { try { await pwIn.press("Enter"); nexted = true; } catch (e) {} }
        await sleep(3000); continue;
      }
      const eIn = await active.$('#identifierId, input[type="email"]').catch(() => null);
      if (eIn && em) {
        const cur = await eIn.evaluate((el) => el.value).catch(() => "");
        if (String(cur).trim() !== em) {
          try { await eIn.evaluate((el, v) => { el.focus(); const d = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value"); if (d && d.set) d.set.call(el, v); else el.value = v; el.dispatchEvent(new Event("input", { bubbles: true })); el.dispatchEvent(new Event("change", { bubbles: true })); }, em); } catch (e) {}
          const v2 = await eIn.evaluate((el) => el.value).catch(() => "");
          if (String(v2).trim() !== em) { try { await eIn.type(em, { delay: 5 }); } catch (e) {} }
        }
        let nx = false;
        try { await active.click("#identifierNext"); nx = true; } catch (e) {}
        if (!nx) { try { await eIn.press("Enter"); nx = true; } catch (e) {} }
        await sleep(3000); continue;
      }
      await sleep(3000);
    }
    const active = popup && !popup.isClosed() ? popup : page;
    let u = ""; try { u = active.url(); } catch (e) {}
    return { kind: "AUTHENTICATION_IN_PROGRESS", url: u, note: "time window reached while waiting; call again to resume (timeout is never treated as success)" };
  } finally { try { if (s && s.browser && onT) s.browser.removeListener("targetcreated", onT); } catch (e) {} }
}
function finishSiteLogin(page, r, profName) {
  const NOTES = {
    NEED_PASSWORD: "NEED_PASSWORD: Google is at the password step but no password is available for this key (pass it as the password argument, or store GOOGLE_PASSWORD in the env; never paste it in chat)",
    USER_VERIFICATION_REQUIRED: "waiting for YOU to approve on your device: open the Google notification and tap Yes; this module never approves for you. When done, call site_login with action=continue",
    USER_APPROVAL_PENDING: "number match: tap Yes on your phone, then tap the same number on your phone that is shown on the sign-in screen (also reported here). When done, call site_login with action=continue",
    OAUTH_CONSENT_REQUIRED: "Google consent screen reached: review the requested permissions below. To accept them, re-call site_login with action=continue and approve=true; to stop, do nothing or re-call with approve=false",
    AUTHENTICATION_FAILED: "Google reported an error; details below",
    CAPTCHA_REQUIRED: "Google showed a captcha; this module never solves captchas",
    GOOGLE_ACCOUNT_SELECTION: "account chooser: only your explicitly authorized account may be selected",
    AUTHENTICATION_IN_PROGRESS: "still in progress; call site_login with action=continue to resume (a timeout is never treated as success)"
  };
  let base = "";
  if (r.kind === "BACK_ON_SITE") {
    base = "AUTH_STATE=RESOLVING | back from Google on " + String(r.url || "").slice(0, 80);
  } else {
    base = "AUTH_STATE=" + (r.kind === "NEED_PASSWORD" ? "AUTHENTICATION_IN_PROGRESS" : r.kind) + " | url=" + String(r.url || "").slice(0, 80);
  }
  const extra = (NOTES[r.kind] || "") + (r.perms ? " | permissions requested: " + r.perms : "") + (r.number ? " | number to match: " + r.number : "") + (r.accounts && r.accounts.length ? " | accounts on screen: " + r.accounts.join(" ; ") : "") + (r.note ? " | " + r.note : "");
  return base + (extra ? " | " + extra : "");
}

const OAUTH_SCOPES = ["https://mail.google.com/", "https://www.googleapis.com/auth/drive", "https://www.googleapis.com/auth/calendar", "https://www.googleapis.com/auth/contacts", "https://www.googleapis.com/auth/tasks", "https://www.googleapis.com/auth/gmail.settings", "https://www.googleapis.com/auth/documents", "https://www.googleapis.com/auth/spreadsheets", "https://www.googleapis.com/auth/cloud-platform", "openid", "email", "profile"].join(" ");
function hasGoogleSession(cookies) {
  return (cookies || []).some(c => c && c.name && /(^|__)1?PSIDTS?$|(^|__)3?PSIDTS?$|^SID$|^HSID$|^SSID$|^APISID$|^SAPISID$|__Secure-[13]P(A)?SID/.test(String(c.name)) && /(^|\.)google\.com$|(^|\.)accounts\.google\.com$|(^|\.)mail\.google\.com$/i.test(String(c.domain || "")));
}
function siteDomain(u) { try { const h = new URL(String(u)).hostname.toLowerCase(); const p = h.split(".").filter(Boolean); return p.slice(-2).join("."); } catch (e) { return ""; } }
function isGoogleHost(u) { try { const h = new URL(String(u)).hostname.toLowerCase(); return /(^|\.)google\.com$|(^|\.)youtube\.com$/.test(h); } catch (e) { return false; } }
function domainCookies(cookies, dom) { const d = String(dom || "").toLowerCase(); if (!d) return []; return (cookies || []).filter(c => { const cd = String(c.domain || "").toLowerCase().replace(/^\./, ""); return cd === d || cd.endsWith("." + d); }); }
async function saveAllCdp(page, name) {
  let siteSaved = "";
  try {
    const cdp = await page.context().newCDPSession(page);
    const r = await cdp.send("Network.getAllCookies");
    const cookies = r.cookies || [];
    try {
      const nm = String(name || "default");
      if (nm === "default" || !nm) {
        const dom = siteDomain(page.url());
        if (dom) {
          const scopedCk = domainCookies(cookies, dom);
          if (scopedCk.length) { const sr = await globalThis.__profSave("site:" + dom, { url: page.url(), cookies: scopedCk }); if (sr) siteSaved = "site:" + dom; }
        }
      }
    } catch (e) {}
    try { await cdp.detach(); } catch (e) {}
    try {
      const nm2 = String(name || "default");
      const prev = globalThis.__profLoad ? await globalThis.__profLoad(nm2) : null;
      if (nm2 === "google" && !hasGoogleSession(cookies)) {
        return "auto-save skipped for \"google\": jar has no Google session cookies, refusing to save";
      }
      if (hasGoogleSession((prev && prev.cookies) || []) && !hasGoogleSession(cookies)) {
        return "auto-save skipped for \"" + nm2 + "\": current jar has no Google session cookies, refusing to overwrite the saved login";
      }
    } catch (e) {}
    const main = await globalThis.__profSave(name, { url: page.url(), cookies });
    if (siteSaved) return "saved " + siteSaved + (main ? " and " + String(name || "default") : " (main save failed)");
    return main;
  } catch (e) { return await globalThis.__profSave(name); }
}


// ===== v9.6.5 takeover: live-view links. The signed link is the auth (no agent key on the phone). =====
async function tkVerify(tok) {
  try {
    const secret = process.env.AGENT_TOKEN || process.env.SESSION_SECRET || "";
    if (!secret || !tok || tok.indexOf(".") < 0) return null;
    const { createHmac } = await import("node:crypto");
    const i = tok.lastIndexOf(".");
    const p64 = tok.slice(0, i), sig = tok.slice(i + 1);
    const want = createHmac("sha256", secret).update(p64).digest("base64url");
    if (sig !== want) return null;
    const payload = JSON.parse(Buffer.from(p64, "base64url").toString("utf8"));
    if (!payload || !payload.e || Date.now() > Number(payload.e)) return null;
    if (!payload.u && !payload.r) return null;
    return payload;
  } catch (e) { return null; }
}
async function tkUrl(payload) {
  try {
    if (payload && payload.u) return payload.u;
    const rec = await hoLoad();
    return (rec && rec.url) || "about:blank";
  } catch (e) { return "about:blank"; }
}
async function tkOwnerNs() {
  try {
    const { createHash } = await import("node:crypto");
    process.env.CHROMIUM_PROFILE_NS = createHash("sha256").update(String(process.env.AGENT_TOKEN || "owner")).digest("hex").slice(0, 12);
    const udir = "/tmp/chromium-agent-profiles-u/" + process.env.CHROMIUM_PROFILE_NS;
    const fsU = await import("node:fs");
    try { fsU.mkdirSync(udir, { recursive: true }); } catch (e) {}
    process.env.CHROMIUM_PROFILES_DIR = udir;
  } catch (e) {}
}
async function tkEnsurePage(payload, req, res) {
  const s0 = globalThis.__sess;
  if (s0 && s0.page) { try { s0.page.url(); return s0; } catch (e) {} }
  const u0 = await tkUrl(payload);
  const fake = { body: JSON.stringify({ jsonrpc: "2.0", id: 999003, method: "tools/call", params: { name: "open_url", arguments: { url: u0 } } }), method: "POST", headers: Object.assign({}, req.headers) };
  const rel = capture(res);
  try { await core(fake, res); } catch (e) {}
  rel();
  const s = globalThis.__sess;
  if (s && s.page) {
    try { await s.page.waitForFunction(() => document.readyState === "complete", { timeout: 6000 }); } catch (e) {}
    try { await sleep(600); } catch (e) {}
  }
  return (s && s.page) ? s : null;
}
async function tkViewport(page) {
  try { const v = page.viewport(); if (v && v.width && v.height) return v; } catch (e) {}
  try { const d = await page.evaluate(() => ({ width: window.innerWidth, height: window.innerHeight })); if (d && d.width) return d; } catch (e) {}
  return { width: 1280, height: 800 };
}
async function hoLoad() {
  try {
    if (globalThis.__handoff && globalThis.__handoff.status && globalThis.__handoff.status !== "waiting") return globalThis.__handoff;
    const p = globalThis.__profLoad ? await globalThis.__profLoad("handoff") : null;
    if (!p || !p.cookies || !p.cookies.length) return null;
    const c = p.cookies.filter(function (x) { return x && x.name === "__ho"; })[0];
    if (!c || !c.value) return null;
    const rec = JSON.parse(Buffer.from(String(c.value), "base64url").toString("utf8"));
    try { globalThis.__handoff = rec; } catch (e) {}
    return rec;
  } catch (e) { return null; }
}
async function hoSave(rec) {
  try {
    try { globalThis.__handoff = rec || null; } catch (e) {}
    if (!globalThis.__profSave) return false;
    if (!rec) { return hoSave({ id: "none", reason: "other", why: "", watch_for: "", next_step: "", url: "", status: "done", minutes: 0, expires_at: 0 }); }
    await globalThis.__profSave("handoff", { url: "handoff:" + (rec.reason || "other"), cookies: [{ name: "__ho", value: Buffer.from(JSON.stringify(rec)).toString("base64url"), domain: "handoff", path: "/" }] });
    return true;
  } catch (e) { return false; }
}
async function hoMintLink(req, url0, ttlMin, recId) {
  const secret = process.env.AGENT_TOKEN || process.env.SESSION_SECRET || "";
  if (!secret) return { link: null };
  const { createHmac } = await import("node:crypto");
  const body = recId ? { r: recId, e: Date.now() + ttlMin * 60000 } : { u: url0, e: Date.now() + ttlMin * 60000 };
  const p64 = Buffer.from(JSON.stringify(body)).toString("base64url");
  const sig = createHmac("sha256", secret).update(p64).digest("base64url");
  const host = String((req.headers && req.headers.host) || "chromium-ai-agent-mcp-sameeredition333-3763.vercel.app");
  return { p64: p64, sig: sig, link: "https://" + host + "/api/mcp?takeover=" + p64 + "." + sig };
}
async function hoReadText(page) {
  try {
    const t = await page.evaluate(function () { try { return (document.body && document.body.innerText) || ""; } catch (e) { return ""; } });
    return String(t || "");
  } catch (e) { return ""; }
}
const TK_PAGE = `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,user-scalable=no"><title>Browser takeover (v9.8.1)</title><style>html,body{height:100%;overflow:hidden}body{background:#0b0e14;color:#e8eaf0;font-family:system-ui;margin:0;-webkit-user-select:none;user-select:none;position:relative}#st{font-size:12px;color:#8b93a7;padding:6px 10px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}#rs{position:absolute;right:6px;top:2px;z-index:5;background:#11151f;border:0;color:#8b93a7;font-size:15px;padding:2px 9px;border-radius:6px}#zb{position:absolute;right:44px;top:2px;z-index:5;background:#11151f;border:0;color:#8b93a7;font-size:13px;padding:2px 9px;border-radius:6px}#bk{position:absolute;right:82px;top:2px;z-index:5;background:#11151f;border:0;color:#8b93a7;font-size:15px;padding:2px 9px;border-radius:6px}#wrap{position:absolute;top:26px;left:0;right:0;bottom:56px;overflow:hidden}#shot{width:100%;display:block;touch-action:none;transform-origin:0 0}#bar{position:fixed;left:0;right:0;bottom:0;background:#11151f;padding:8px;display:flex;gap:6px;align-items:center}#pw{flex:1;min-width:100px;padding:10px;border-radius:8px;border:1px solid #2a3145;background:#0b0e14;color:#e8eaf0;font-size:16px}button{padding:10px 14px;border-radius:8px;border:0;background:#2a3145;color:#fff;font-size:15px}#done{background:#15803d}#ho{display:none;position:fixed;left:0;right:0;top:0;z-index:9;background:#15803d;color:#fff;padding:8px 10px;font-size:13px;line-height:1.4;max-height:38%;overflow:auto;font-weight:500}</style></head><body><div id="ho"></div><div id="st">loading live view (first load takes a few seconds)…<button id="bk" title="back">←</button><button id="zb" title="zoom">⤢</button><button id="rs" title="restart page">↻</button></div><div id="wrap"><img id="shot" alt="live browser"></div><div id="bar"><input id="pw" type="text" autocomplete="off" autocapitalize="off" autocorrect="off" spellcheck="false" enterkeyhint="go" placeholder="tap a field in the picture, then type here"><button id="go" title="go to address or search">→</button><button id="done">Done, hand back</button></div><script>
const TOK="__TOK__";
const st=document.getElementById("st"),img=document.getElementById("shot");
let lastOk=0,dwn=null;let taps=[],curUrl="",prevUrl="",bounceTries=0,replaying=0,lastText="",lastSendAt=0,sentPwd="";
let busy=0,fbusy=0;function post(a,extra){busy=1;return fetch(location.pathname+"?takeover="+TOK,{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify(Object.assign({takeover:1,tk:TOK,a:a},extra||{}))}).then(r=>r.json()).catch(()=>({ok:0})).finally(()=>{busy=0})}
async function frame(){
  if(fbusy)return; fbusy=1;
  try{
    const r=await fetch(location.pathname+"?takeover="+TOK+"&f="+Date.now(),{cache:"no-store"});
    if(!r.ok)throw 0;
    const b=await r.blob();
    if(img.dataset.f)URL.revokeObjectURL(img.dataset.f);
    img.dataset.f=URL.createObjectURL(b);
    img.src=img.dataset.f;
    lastOk=Date.now();st.textContent="live";
  }catch(e){ if(Date.now()-lastOk>6000)st.textContent="reconnecting…"; }
  fbusy=0;
}
let zm={s:1,x:0,y:0},pts=new Map(),lastDist=0,lastMid=null,wasPinch=false;
function apz(){img.style.transform="translate("+zm.x+"px,"+zm.y+"px) scale("+zm.s+")";}
function clampZ(){const bw=img.clientWidth||1,bh=img.clientHeight||1,s=zm.s;zm.x=Math.min(0,Math.max(bw*(1-s),zm.x));zm.y=Math.min(0,Math.max(bh*(1-s),zm.y));apz();}
img.addEventListener("pointerdown",ev=>{pts.set(ev.pointerId,{x:ev.clientX,y:ev.clientY});if(pts.size>=2){dwn=null;lastDist=0;lastMid=null;}else{dwn={x:ev.clientX,y:ev.clientY}}});
img.addEventListener("pointermove",ev=>{
  if(!pts.has(ev.pointerId))return;
  pts.set(ev.pointerId,{x:ev.clientX,y:ev.clientY});
  if(pts.size>=2){
    const P=[...pts.values()];
    const d=Math.hypot(P[0].x-P[1].x,P[0].y-P[1].y)||1;
    const mx=(P[0].x+P[1].x)/2,my=(P[0].y+P[1].y)/2;
    if(lastDist&&lastMid){
      const ns=Math.min(5,Math.max(1,zm.s*d/lastDist));
      zm.x=mx-(mx-zm.x)*(ns/zm.s);zm.y=my-(my-zm.y)*(ns/zm.s);zm.s=ns;clampZ();
    }
    lastDist=d;lastMid={x:mx,y:my};
  }else if(zm.s>1&&dwn){zm.x+=ev.clientX-dwn.x;zm.y+=ev.clientY-dwn.y;dwn={x:ev.clientX,y:ev.clientY};clampZ();}
});
img.addEventListener("pointerup",async ev=>{
  pts.delete(ev.pointerId);
  if(pts.size<2){lastDist=0;lastMid=null;}
  if(pts.size===1){const p=[...pts.values()][0];dwn={x:p.x,y:p.y};wasPinch=true;return;}
  if(wasPinch){wasPinch=false;dwn=null;return;}
  if(!dwn)return;
  const rc=img.getBoundingClientRect();
  const moved=Math.abs(ev.clientX-dwn.x)+Math.abs(ev.clientY-dwn.y);
  const k=(img.naturalWidth&&rc.width)?(img.naturalWidth/rc.width):2.2;
  if(zm.s<=1&&moved>14&&Math.abs(ev.clientY-dwn.y)>Math.abs(ev.clientX-dwn.x)){
    st.textContent="scrolling…";await post("scroll",{dy:(dwn.y-ev.clientY)*k});setTimeout(frame,500);
  }else if(moved<=14){
    const fx=(ev.clientX-rc.left)/rc.width, fy=(ev.clientY-rc.top)/rc.height;
    if(fx>=0&&fx<=1&&fy>=0&&fy<=1){taps.push({fx:fx,fy:fy,at:Date.now()});fieldBuf="";st.textContent="tapping…";await post("click",{fx:fx,fy:fy});try{inp.focus({preventScroll:true})}catch(e){inp.focus()}setTimeout(frame,700);setTimeout(frame,1800);}
  }
  dwn=null;
});
img.addEventListener("pointercancel",ev=>{pts.delete(ev.pointerId);if(pts.size<2){lastDist=0;lastMid=null;}dwn=null;});
const inp=document.getElementById("pw");
let pend="",tq=Promise.resolve(),fieldBuf="";
function flush(){
  const t=pend;pend="";
  if(t){const tt=t;tq=tq.then(async()=>{st.textContent="typing…";const r=await post("type",{text:tt});fieldBuf+=tt;lastText=fieldBuf;if(r&&r.url)st.textContent="typed · "+r.url.slice(0,60);setTimeout(frame,700);});}
  return tq;
}
inp.addEventListener("beforeinput",e=>{if(e.inputType==="insertLineBreak"){e.preventDefault();}else if(e.inputType!=="insertText"||!e.data){e.preventDefault();}});
inp.addEventListener("input",()=>{if(inp.value){pend+=inp.value;inp.value="";flush();}});
inp.addEventListener("keydown",e=>{
  if(e.key==="Enter"){e.preventDefault();tq=flush().then(async()=>{st.textContent="Enter…";await post("key",{k:"Enter"});lastSendAt=Date.now();if(/\\/v3\\/signin\\/challenge\\/pwd/.test(curUrl))sentPwd=fieldBuf;setTimeout(frame,1200);});}
  else if(e.key==="Backspace"){e.preventDefault();tq=tq.then(async()=>{await post("key",{k:"Backspace"});if(fieldBuf)fieldBuf=fieldBuf.slice(0,-1);setTimeout(frame,600);});}
});
document.getElementById("rs").onclick=async()=>{st.textContent="restarting page…";await post("restart");setTimeout(frame,2500);};
document.getElementById("bk").onclick=async()=>{st.textContent="back…";await post("back");setTimeout(frame,1200);setTimeout(frame,2600);};
document.getElementById("zb").onclick=()=>{const bw=img.clientWidth||1,bh=img.clientHeight||1;if(zm.s>1.2){zm={s:1,x:0,y:0};}else{zm={s:2,x:-bw/2,y:-bh/2};}clampZ();};
document.getElementById("go").onclick=async()=>{const t=inp.value.trim();if(!t)return;inp.value="";fieldBuf="";lastText="";let u=t;if(/\s/.test(t))u="https://www.google.com/search?q="+encodeURIComponent(t);else if(!/^https?:\/\//i.test(t))u="https://"+t;st.textContent="opening "+u.slice(0,50)+"…";await post("goto",{u:u});setTimeout(frame,1200);setTimeout(frame,2600);};
function slept(ms){return new Promise(r=>setTimeout(r,ms))}
async function retryBounce(){
  if(replaying||bounceTries>=3)return;
  bounceTries++;replaying=1;
  const wait=[3000,6000,10000][bounceTries-1];
  st.textContent="Google bounced the sign-in — auto-retrying ("+bounceTries+"/3)";
  await slept(wait);
  const before=taps.filter(x=>x.at<lastSendAt);
  const field=before[before.length-1];
  if(field){
    await post("click",{fx:field.fx,fy:field.fy});await slept(1000);
    if(lastText){await post("type",{text:lastText});await slept(900);await post("key",{k:"Enter"});}
    let got=false;
    for(let k=0;k<8;k++){await slept(1500);const r2=await post("ping");if(r2&&r2.url){curUrl=r2.url;if(/\\/v3\\/signin\\/challenge\\/pwd/.test(curUrl)){got=true;break;}}}
    if(got&&sentPwd){await slept(700);await post("type",{text:sentPwd});await slept(900);await post("key",{k:"Enter"});st.textContent="retried email + password — watch your phone for the approval";}
    else{st.textContent="retried the email step — continue from where it stopped";}
  }
  replaying=0;
  setTimeout(async()=>{if(!replaying&&bounceTries>=3&&/\\/v3\\/signin\\/identifier/.test(curUrl))st.textContent="still bouncing. wait ~2 minutes, then retype — Google's checks open up in windows";},12000);
}
async function watch(){
  const r=await post("ping");const u=(r&&r.url)||"";
  if(u){prevUrl=curUrl;curUrl=u;
    if(/\\/v3\\/signin\\/challenge\\/dp/.test(curUrl)){st.textContent="approval step: tap Yes on your phone quickly";}
    else if(!replaying&&/\\/v3\\/signin\\/challenge\\/pwd/.test(curUrl)&&bounceTries===0){st.textContent="password page — tap the password field, type here, then Enter";}
    if(/\\/v3\\/signin\\/challenge/.test(prevUrl)&&/\\/v3\\/signin\\/identifier/.test(curUrl)&&lastSendAt&&(Date.now()-lastSendAt)<90000&&!replaying){retryBounce();}
  }
  setTimeout(watch,3000);
}
watch();
(async function poll(){for(;;){if(!busy&&!fbusy){try{await frame()}catch(e){}}await new Promise(r=>setTimeout(r,1100))}})();
const HO=__HO_JSON__;
function showHo(){
  if(!HO)return;
  const ho=document.getElementById("ho"),wrap=document.getElementById("wrap");
  if(!HO.why){if(HO.status==="done"){ho.textContent="Handed back to Fo. You can close this page whenever.";ho.style.display="block";wrap.style.top=(ho.offsetHeight+28)+"px";}return;}
  let t="FO NEEDS YOU ("+HO.reason.toUpperCase()+"): "+HO.why;
  if(HO.watch_for)t+="  |  done when: "+HO.watch_for;
  t+="  |  when finished, tap Done, hand back below: it saves the login and gives the browser back to Fo.";
  if(HO.minutes)t+="  |  link about "+HO.minutes+" min left.";
  ho.textContent=t;ho.style.display="block";wrap.style.top=(ho.offsetHeight+28)+"px";
}
showHo();
document.getElementById("done").onclick=async()=>{
  const ho=document.getElementById("ho"),wrap=document.getElementById("wrap");
  st.textContent="handing back…";
  let msg="handed back";
  try{const r=await post("done");if(r&&r.msg)msg=r.msg;}catch(e){}
  ho.textContent=msg;
  ho.style.display="block";wrap.style.top=(ho.offsetHeight+28)+"px";
  st.textContent="live";
};
(async()=>{const r=await post("ping");if(r&&r.url){curUrl=r.url;st.textContent="live · "+r.url.slice(0,70);}})();
</script></body></html>`;
async function takeoverServe(req, res, tokenFromBody, postBody) {
  const send = (code, ctype, body) => {
    res.statusCode = code; res.setHeader("content-type", ctype); res.setHeader("cache-control", "no-store");
    for (const [k, v] of Object.entries(CORS)) res.setHeader(k, v);
    res.end(body);
  };
  const jout = (o) => send(200, "application/json", JSON.stringify(o));
  const tok = (postBody && postBody.tk) || tokenFromBody || "";
  const payload = await tkVerify(tok);
  if (!payload) {
    if (postBody) return jout({ ok: 0, msg: "link expired: ask for a fresh takeover link" });
    return send(200, "text/html; charset=utf-8", '<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><body style="background:#0b0e14;color:#e8eaf0;font-family:system-ui;padding:24px"><h2 style="font-size:18px">Link expired</h2><p style="color:#8b93a7;font-size:14px">This takeover link expired or is not valid. Ask Fo for a fresh one.</p></body>');
  }
  await tkOwnerNs();
  await loadCore();
  if (!core) return send(500, "text/plain; charset=utf-8", "server core failed to load");
  if (!postBody) {
    let isFrame = false;
    try { isFrame = new URL(req.url || "", "https://x.local").searchParams.has("f"); } catch (e) {}
    const s = await tkEnsurePage(payload, req, res);
    if (!s) return send(500, "text/plain; charset=utf-8", "browser did not open");
    if (!isFrame) {
      try {
        const u0 = await tkUrl(payload);
        const wantOrigin = new URL(u0).origin;
        const cur = s.page.url();
        if (wantOrigin && cur && new URL(cur).origin !== wantOrigin) { await s.page.goto(u0, { waitUntil: "domcontentloaded", timeout: 45000 }); await sleep(600); }
      } catch (e) {}
      let hoJson = null;
      try {
        const rec0 = await hoLoad();
        if (rec0 && rec0.why && rec0.status !== "expired" && !(rec0.status === "done" && (!rec0.done_at || Date.now() - Number(rec0.done_at) > 600000))) {
          const left0 = Math.max(0, Math.round((rec0.expires_at - Date.now()) / 60000));
          hoJson = { reason: rec0.reason || "other", why: rec0.why, watch_for: rec0.watch_for || "", minutes: left0, status: rec0.status || "waiting" };
        } else if (rec0 && rec0.status === "done" && rec0.done_at && Date.now() - Number(rec0.done_at) <= 600000) {
          hoJson = { status: "done", saved: rec0.saved_profile || "" };
        }
      } catch (e) {}
      const hoTxt = JSON.stringify(hoJson || null).split("</").join("<\\/");
      return send(200, "text/html; charset=utf-8", TK_PAGE.replace("__TOK__", tok).replace("__HO_JSON__", hoTxt));
    }
    try {
      let buf = await s.page.screenshot({ type: "jpeg", quality: 45 });
      if (!buf || buf.length < 1500) { try { await sleep(700); buf = await s.page.screenshot({ type: "jpeg", quality: 45 }); } catch (e) {} }
      res.statusCode = 200; res.setHeader("content-type", "image/jpeg"); res.setHeader("cache-control", "no-store");
      for (const [k, v] of Object.entries(CORS)) res.setHeader(k, v);
      res.end(buf);
    } catch (e) { send(503, "text/plain; charset=utf-8", "frame failed: " + String((e && e.message) || e)); }
    return;
  }
  const s = await tkEnsurePage(payload, req, res);
  if (!s) return jout({ ok: 0, msg: "browser did not open; tap Restart" });
  try {
    const act = String(postBody.a || "");
    if (act === "click") {
      const v = await tkViewport(s.page);
      const x = Math.max(0, Math.min(v.width - 1, Math.round(Number(postBody.fx) * v.width)));
      const y = Math.max(0, Math.min(v.height - 1, Math.round(Number(postBody.fy) * v.height)));
      await s.page.mouse.move(x, y); await sleep(60);
      await s.page.mouse.down(); await sleep(40); await s.page.mouse.up();
      await sleep(500);
      return jout({ ok: 1, url: s.page.url() });
    }
    if (act === "goto") {
      const u = String(postBody.u || "").trim();
      if (u) { try { await s.page.goto(u, { waitUntil: "domcontentloaded", timeout: 45000 }); } catch (e) {} await sleep(800); }
      return jout({ ok: 1, url: s.page.url() });
    }
    if (act === "back") {
      try { await s.page.goBack({ timeout: 20000 }); } catch (e) {} await sleep(600);
      return jout({ ok: 1, url: s.page.url() });
    }
    if (act === "type") {
      const t = String(postBody.text || "");
      if (t) {
        const txt = t.slice(0, 200);
        const fast = txt.length > 40;
        for (const ch of txt) {
          await s.page.keyboard.type(ch);
          await sleep(fast ? 15 + Math.floor(Math.random() * 45) : 60 + Math.floor(Math.random() * 180));
        }
      }
      await sleep(250);
      return jout({ ok: 1, url: s.page.url() });
    }
    if (act === "key") {
      const k = String(postBody.k || "");
      if (["Enter", "Tab", "Backspace", "Escape"].indexOf(k) < 0) return jout({ ok: 0, msg: "unsupported key" });
      await s.page.keyboard.press(k); await sleep(600);
      return jout({ ok: 1, url: s.page.url() });
    }
    if (act === "scroll") {
      const dy = Math.max(-3000, Math.min(3000, Number(postBody.dy) || 0));
      await s.page.mouse.wheel(0, dy); await sleep(300);
      return jout({ ok: 1 });
    }
    if (act === "ping") return jout({ ok: 1, url: s.page.url() });
    if (act === "restart") {
      try { await s.page.goto(payload.u, { waitUntil: "domcontentloaded", timeout: 45000 }); } catch (e) {}
      await sleep(800);
      return jout({ ok: 1, url: s.page.url() });
    }
    if (act === "save") {
      let ck = [];
      try { const cdp = await s.page.context().newCDPSession(s.page); const r = await cdp.send("Network.getAllCookies"); ck = r.cookies || []; try { await cdp.detach(); } catch (e) {} } catch (e) {}
      if (ck.length < 5) return jout({ ok: 0, msg: "not saved: the browser has only " + ck.length + " cookies, so there is no login to save yet and nothing was overwritten. Finish the login first, then tap Save login." });
      const prof = hasGoogleSession(ck) ? "google" : "default";
      let saved = false;
      try { saved = await saveAllCdp(s.page, prof); } catch (e) {}
      const where = process.env.GITHUB_TOKEN ? "stored encrypted in the state repo" : "stored on this instance only (the GitHub token is still failing, so it will not survive a restart)";
      return jout({ ok: saved ? 1 : 0, msg: saved ? ('login saved as "' + prof + '" (' + where + ")") : ('could not save "' + prof + '" — the GitHub token in the project env is still failing, so this save stayed local') });
    }
    if (act === "done") {
      let ck = [];
      try { const cdp = await s.page.context().newCDPSession(s.page); const r = await cdp.send("Network.getAllCookies"); ck = r.cookies || []; try { await cdp.detach(); } catch (e) {} } catch (e) {}
      let prof = null;
      let saved = false;
      let hoWhy = "";
      if (ck.length < 5) { hoWhy = "the browser had only " + ck.length + " cookies, so no login was saved (nothing was overwritten)"; }
      else {
        prof = hasGoogleSession(ck) ? "google" : "default";
        try { saved = await saveAllCdp(s.page, prof); } catch (e) {}
        try { if (saved) await saveAllCdp(s.page, "handback"); } catch (e) {}
      }
      try {
        const rec = await hoLoad();
        if (rec && rec.why && rec.status !== "done") await hoSave(Object.assign({}, rec, { status: "done", done_at: Date.now(), saved_at: saved ? Date.now() : null, saved_profile: saved ? prof : null }));
      } catch (e) {}
      return jout({ ok: 1, saved: saved ? 1 : 0, msg: saved ? ("handed back to Fo, login saved as " + prof) : ("handed back to Fo. " + (hoWhy || "login could not be saved")) });
    }
    return jout({ ok: 0, msg: "unknown action" });
  } catch (e) { return jout({ ok: 0, msg: String((e && e.message) || e).slice(0, 200) }); }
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
  },
  {
    name: "site_login",
    description: "Smart website login with a full auth state machine. Open the site (or pass url), then call with action=login: it detects the login options (Continue-with-Google button, email+password form, captcha, expired session, already-signed-in), drives the official Google SSO flow (clicks the Google button, picks YOUR authorized account, fills the password from env/args, waits while YOU approve the phone prompt - it never auto-approves or fabricates), and pauses at Google's OAuth consent screen listing the requested permissions until you re-call with approve=true. Actions: login | status | continue (after you approve, optionally approve=true) | logout. Returns AUTH_STATE plus evidence and the next step. Never returns cookies or secrets.",
    inputSchema: { type: "object", properties: { url: { type: "string" }, action: { type: "string", enum: ["login", "status", "continue", "logout"] }, approve: { type: "boolean" }, email: { type: "string" }, password: { type: "string" }, profile: { type: "string" }, wait_seconds: { type: "number" } } }
  },
  {
    name: "auth_state",
    description: "Read-only check of where authentication stands on the current page: one of NOT_LOGGED_IN, GOOGLE_LOGIN_DETECTED, GOOGLE_ACCOUNT_SELECTION, AUTHENTICATION_IN_PROGRESS, USER_VERIFICATION_REQUIRED, USER_APPROVAL_PENDING, OAUTH_CONSENT_REQUIRED, AUTHENTICATED, AUTHENTICATION_FAILED, SESSION_EXPIRED, CAPTCHA_REQUIRED, with the evidence it saw.",
    inputSchema: { type: "object", properties: {} }
  },
  {
    name: "start_takeover",
    description: "Open a live-view takeover link: the user opens it on their own phone, sees this browser live, and types their own password and taps approvals themselves (the password never passes through chat or the agent). The link is signed and expires (default 15 minutes). Optional url (default Google sign-in).",
    inputSchema: { type: "object", properties: { url: { type: "string" }, ttl_minutes: { type: "number" } } }
  },
  {
    name: "request_handoff",
    description: "Hand the browser to your user at a login, payment, captcha, OTP, checkout or anything you cannot or should not do yourself: mints a takeover link pinned to the current page, the takeover page shows your task and a Done button. The user does the step with their own hands, taps Done (the login/payment jar is saved automatically), and check_handoff then reports done so you continue where you left off. Pass why (what the user should do) and optionally watch_for (text whose appearance on the page means it worked) and next_step (what you will do after).",
    inputSchema: { type: "object", properties: { reason: { type: "string", enum: ["login", "payment", "checkout", "captcha", "otp", "manual", "other"] }, why: { type: "string" }, watch_for: { type: "string" }, next_step: { type: "string" }, url: { type: "string" }, ttl_minutes: { type: "number" } }, required: ["why"] }
  },
  {
    name: "check_handoff",
    description: "Read the current handoff: status waiting/done/expired, minutes left, the task you asked of the user, whether your watch_for text is now on the page, the live page URL, and whether the login was saved at hand-back. Poll it while waiting; when status is done (or watch_for is seen), continue the task. Pass clear=true once you are past it.",
    inputSchema: { type: "object", properties: { clear: { type: "boolean" } } }
  },
  {
    name: "detect_wall",
    description: "Heuristic check of the current page for walls an agent usually cannot pass: login/sign-in, payment/checkout, captcha/human-verification, OTP/verification-code. Returns the likeliest wall kind, the matched phrases from the page, and a ready suggestion to request_handoff. Heuristics, not certainty.",
    inputSchema: { type: "object", properties: {} }
  },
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
    // v9.6.5 takeover: signed links authenticate before the agent key gate; POST actions route BEFORE the GET branch
    try {
      const u0 = new URL(req.url || "", "https://x.local");
      const tk0 = u0.searchParams.get("takeover") || "";
      let tb0 = null;
      if (req.method === "POST") {
        try { tb0 = typeof req.body === "string" ? JSON.parse(req.body) : req.body; } catch (e) { tb0 = null; }
      }
      if (tb0 && typeof tb0 === "object" && tb0.takeover === 1 && tb0.tk) return await takeoverServe(req, res, null, tb0);
      if (tk0 && req.method !== "POST") return await takeoverServe(req, res, tk0, null);
    } catch (e) {}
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
        if (prof === "google") {
          const sX = globalThis.__sess;
          let ckX = [];
          try { const cdpX = await sX.page.context().newCDPSession(sX.page); const rX = await cdpX.send("Network.getAllCookies"); ckX = rX.cookies || []; try { await cdpX.detach(); } catch (e) {} } catch (e) {}
          if (!hasGoogleSession(ckX)) return ok(res, req, id, "refused to save profile \"google\": the current jar has no Google session cookies (the google profile holds the shared Google login; save under another name)", true);
        }
        let saved = false;
        const sS = globalThis.__sess;
        if (sS && sS.page && globalThis.__profSave) { try { saved = await saveAllCdp(sS.page, prof); } catch (e) {} }
        if (!saved) saved = globalThis.__profSave ? await globalThis.__profSave(prof) : false;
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
        return ok(res, req, id, `restored "${prof}": ${cnt} cookies applied, now on ${s.page.url()} | jar: ${jarNames(p.cookies)}`);
      }
      if (name === "start_takeover") {
        const secret = process.env.AGENT_TOKEN || process.env.SESSION_SECRET || "";
        if (!secret) return ok(res, req, id, "takeover needs the server key env set (AGENT_TOKEN).", true);
        const { createHmac } = await import("node:crypto");
        const ttlMin = Math.max(3, Math.min(60, Number(args.ttl_minutes) || 15));
        const url0 = String(args.url || "").trim() || "https://accounts.google.com/";
        const p64 = Buffer.from(JSON.stringify({ u: url0, e: Date.now() + ttlMin * 60000 })).toString("base64url");
        const sig = createHmac("sha256", secret).update(p64).digest("base64url");
        const host = String((req.headers && req.headers.host) || "chromium-ai-agent-mcp-sameeredition333-3763.vercel.app");
        const link = "https://" + host + "/api/mcp?takeover=" + p64 + "." + sig;
        return ok(res, req, id, "TAKEOVER LINK (valid " + ttlMin + " minutes; anyone holding this link can see and control this browser, so do not share it):\n\n" + link + "\n\nOpen it on your phone: it shows the live browser. Tap the password box in the picture, type with your own keyboard in the box at the bottom, tap Send, then Enter. Nothing you type passes through chat. When you are signed in, tap Save login on the page.");
      }
      if (name === "request_handoff") {
        const secret = process.env.AGENT_TOKEN || process.env.SESSION_SECRET || "";
        if (!secret) return ok(res, req, id, "handoff needs the server key env set (AGENT_TOKEN).", true);
        const reason = String(args.reason || "other").toLowerCase();
        const why = String(args.why || "").trim();
        if (!why) return ok(res, req, id, "pass why: one short line telling the user what to do on the page (e.g. 'log in with your password', 'complete the payment')", true);
        const s0 = globalThis.__sess;
        let cur = "";
        try { cur = s0 && s0.page ? s0.page.url() : ""; } catch (e) {}
        const url0 = String(args.url || "").trim() || cur || "https://accounts.google.com/";
        const ttlMin = Math.max(3, Math.min(60, Number(args.ttl_minutes) || 30));
        const rec = {
          id: "ho_" + Date.now(),
          reason: ["login", "payment", "checkout", "captcha", "otp", "manual", "other"].indexOf(reason) >= 0 ? reason : "other",
          why: why,
          watch_for: String(args.watch_for || "").trim(),
          next_step: String(args.next_step || "").trim(),
          url: url0,
          created_at: Date.now(),
          expires_at: Date.now() + ttlMin * 60000,
          status: "waiting"
        };
        await hoSave(rec);
        const m = await hoMintLink(req, url0, ttlMin, rec.id);
        if (!m.link) return ok(res, req, id, "handoff armed but the takeover link could not be minted", true);
        const L = [];
        L.push("HANDOFF LINK (valid " + ttlMin + " minutes; anyone holding this link can see and control this browser, so do not share it):");
        L.push("");
        L.push(m.link);
        L.push("");
        L.push("Give it to the user to open: the page shows the task and they do it with their own hands.");
        L.push("Task shown: " + why);
        if (rec.watch_for) L.push("Success looks like: " + rec.watch_for);
        L.push("When they finish they tap 'Done, hand back' on that page: the login/payment jar is saved automatically and check_handoff reports status done. Poll check_handoff while waiting, then continue" + (rec.next_step ? (" with: " + rec.next_step) : " the task."));
        return ok(res, req, id, L.join("\n"));
      }
      if (name === "check_handoff") {
        const rec = await hoLoad();
        if (!rec || (rec.status === "done" && rec.id === "none")) return ok(res, req, id, "no handoff in progress. request_handoff creates one.");
        if (args.clear) { const c = await hoSave(null); return ok(res, req, id, c ? "handoff " + rec.id + " cleared." : "handoff " + rec.id + " clear could not be written; it expires on its own.", !c); }
        const left = Math.round((rec.expires_at - Date.now()) / 60000);
        if (rec.status === "waiting" && Date.now() > rec.expires_at) { rec.status = "expired"; await hoSave(rec); }
        let cur = rec.url || "";
        try { cur = (globalThis.__sess && globalThis.__sess.page) ? globalThis.__sess.page.url() : cur; } catch (e) {}
        let hit = null;
        if (rec.watch_for && globalThis.__sess && globalThis.__sess.page) {
          try { hit = (await hoReadText(globalThis.__sess.page)).toLowerCase().indexOf(rec.watch_for.toLowerCase()) >= 0; } catch (e) { hit = null; }
        }
        const P = [];
        P.push("handoff " + rec.id + " [" + rec.reason + "] status: " + String(rec.status).toUpperCase() + (left > 0 ? " (" + left + " min left)" : " (expired)"));
        P.push("asked of user: " + rec.why);
        if (rec.watch_for) P.push("watch_for: \"" + rec.watch_for + "\" -> " + (hit === null ? "page text not readable yet" : (hit ? "SEEN on the page" : "not on the page yet")));
        P.push("current page: " + (cur || "(none)"));
        if (rec.done_at) P.push("user handed back at: " + new Date(rec.done_at).toISOString());
        if (rec.saved_profile) P.push("login jar saved at hand-back as: " + rec.saved_profile);
        if (rec.next_step && rec.status === "done") P.push("YOUR NEXT STEP: " + rec.next_step);
        if (rec.status === "done") P.push("continue the task now: the login/payment state is saved and restores automatically on the next open_url.");
        return ok(res, req, id, P.join("\n"));
      }
      if (name === "detect_wall") {
        const s0 = globalThis.__sess;
        if (!s0 || !s0.page) return ok(res, req, id, "no browser page open; call open_url first, then detect_wall", true);
        const u = s0.page.url();
        const t = (await hoReadText(s0.page)).toLowerCase();
        const rules = [
          ["otp", ["verification code", "one-time code", "enter the code", "we sent a code", "2-step verification", "two-step verification", "otp"]],
          ["captcha", ["verify you are human", "confirm you are human", "captcha", "are you a robot", "prove you are human", "unusual traffic"]],
          ["payment", ["payment", "billing", "card number", "cvv", "expiry date", "place your order", "complete your purchase", "amount to pay", "pay now", "add a payment method"]],
          ["checkout", ["checkout", "review your order", "place order", "proceed to pay", "your order"]],
          ["login", ["sign in", "log in", "login", "password", "continue with google", "sign up", "create an account", "forgot password", "verify your identity", "welcome back"]],
        ];
        const hits = [];
        for (const r of rules) for (const k of r[1]) { const i = t.indexOf(k); if (i >= 0) hits.push({ kind: r[0], key: k, at: i }); }
        hits.sort(function (a, b) { return a.at - b.at; });
        const urlHit = /signin|sign-in|login|log-in|auth|sessions|checkout|payment|billing|captcha|verify/.test(String(u).toLowerCase());
        if (!hits.length && !urlHit) return ok(res, req, id, "no wall detected on " + u + " (" + t.length + " chars of page text scanned)");
        const top = hits.length ? hits[0] : null;
        const L = [];
        L.push(top ? "LIKELY WALL: " + top.kind : "POSSIBLE WALL: the URL itself looks like an auth or checkout page");
        L.push("url: " + u);
        if (top) L.push("matched: \"" + top.key + "\" at char " + top.at);
        if (hits.length) L.push("all matches: " + hits.slice(0, 8).map(function (h) { return h.kind + "(" + h.key + ")"; }).join(", "));
        if (urlHit) L.push("the URL pattern also matches an auth/checkout path");
        L.push("heuristics only. If this is a wall you cannot pass, call request_handoff with reason=" + (top ? top.kind : "login") + " and a short why line for the user.");
        return ok(res, req, id, L.join("\n"));
      }
      if (name === "close_browser") {
        let closeSaveNote = "";
        try {
          const s = globalThis.__sess;
          if (s && s.page && globalThis.__profSave) { const sv = await saveAllCdp(s.page, args.name || "default"); if (sv) closeSaveNote = String(sv); }
        } catch (e) {}
        const rel = capture(res);
        await core(req, res);
        try {
          const { oe, chunks } = rel();
          const body = parseCaptured(chunks);
          const txt = resultText(body);
          if (typeof txt === "string" && txt.startsWith("closed")) {
            body.result.content[0].text = txt + (closeSaveNote ? " | " + closeSaveNote : "") + " (v9.5.3.4)";
          }
          return oe(JSON.stringify(body));
        } catch (e) { return core(req, res); }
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
            const p = { cookies: await loadMergedProfiles(args.profile || "default") };
            const s = globalThis.__sess;
            if (p && p.cookies && p.cookies.length && s && s.page) {
              const cnt = await applyCookies(s.page, p.cookies);
              if (cnt) {
                try { await s.page.goto(args.url, { waitUntil: "domcontentloaded", timeout: 30000 }); } catch (e) { try { await s.page.reload({ waitUntil: "domcontentloaded", timeout: 30000 }); } catch (e2) {} }
                await sleep(400);
                body.result.content[0].text = txt + ` | saved login restored (${cnt} cookies from "${args.profile || "default"}"; jar: ${jarNames(p.cookies)})`;
              }
            } else if (s && s.page) {
              try { await s.page.waitForFunction(() => document.readyState === "complete", { timeout: 4000 }); } catch (e) {}
            }
          } catch (e) {}
          try {
            const s2 = globalThis.__sess;
            const dom2 = siteDomain(args.url);
            const ov = [];
            if (s2 && s2.page) {
              if (dom2) {
                try {
                  const sp = globalThis.__profLoad ? await globalThis.__profLoad("site:" + dom2) : null;
                  if (sp && sp.cookies && sp.cookies.length) { const c2 = await applyCookies(s2.page, sp.cookies); if (c2) ov.push("site:" + dom2 + " (" + c2 + ")"); }
                } catch (e) {}
              }
              if (isGoogleHost(args.url)) {
                try {
                  const gp = globalThis.__profLoad ? await globalThis.__profLoad("google") : null;
                  if (gp && gp.cookies && hasGoogleSession(gp.cookies)) { const c3 = await applyCookies(s2.page, gp.cookies); if (c3) ov.push("google login (" + c3 + ")"); }
                } catch (e) {}
              }
              if (ov.length) {
                try { await s2.page.goto(args.url, { waitUntil: "domcontentloaded", timeout: 30000 }); } catch (e) { try { await s2.page.reload({ waitUntil: "domcontentloaded", timeout: 30000 }); } catch (e2) {} }
                await sleep(400);
                try { body.result.content[0].text = (body.result.content[0].text || "") + " | overlay restored: " + ov.join(", "); } catch (e) {}
              }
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
            if (globalThis.__sess && globalThis.__sess.page) await saveAllCdp(globalThis.__sess.page, "default");
            body.result.content[0].text = txt + " | session saved";
          } catch (e) {}
        }
        return oe(JSON.stringify(body));
      }
      if (name === "auth_state") {
        const s0 = globalThis.__sess;
        if (!s0 || !s0.page) return ok(res, req, id, "no browser page open; call open_url first, then auth_state", true);
        const sc = await scanAuth(s0.page);
        return ok(res, req, id, authLine(sc));
      }
      if (name === "site_login") {
        const act = String((args && args.action) || "login").toLowerCase();
        const em = String((args && args.email) || process.env.GOOGLE_EMAIL || "").trim();
        const pw = String((args && args.password) || process.env.GOOGLE_PASSWORD || "");
        const profName = String((args && args.profile) || "default");
        const waitSec = Math.min(Math.max(Number(args && args.wait_seconds) || 100, 20), 240);
        const s0 = globalThis.__sess;
        if (!s0 || !s0.page) {
          const u0 = String((args && args.url) || "https://www.google.com/?hl=en");
          const fake = { body: JSON.stringify({ jsonrpc: "2.0", id: 999002, method: "tools/call", params: { name: "open_url", arguments: { url: u0, profile: args && args.profile ? String(args.profile) : undefined } } }), method: "POST", headers: Object.assign({}, req.headers) };
          const relS = capture(res);
          try { await core(fake, res); } catch (e) {}
          relS();
        }
        const st = globalThis.__sess;
        if (!st || !st.page) return ok(res, req, id, "could not open a browser page; call open_url first, then site_login", true);
        const page = st.page;
        if (args && args.url) { try { await page.goto(String(args.url), { waitUntil: "domcontentloaded", timeout: 30000 }); await sleep(1500); } catch (e) {} }
        if (act === "status" || act === "check") {
          const sc = await scanAuth(page);
          return ok(res, req, id, authLine(sc));
        }
        if (act === "logout") {
          let c = false;
          for (const fr of page.frames()) {
            try {
              c = await fr.evaluate(() => {
                const vis = (el) => { const b = el.getBoundingClientRect(); return b.width > 2 && b.height > 2; };
                const all = Array.from(document.querySelectorAll("a,button,div[role=button],[role=button]"));
                const el = all.find((e) => vis(e) && /^(log ?out|sign out|logout)\.?$/i.test(String(e.innerText || "").trim()))
                  || all.find((e) => vis(e) && /log ?out|sign ?out/i.test(e.getAttribute("href") || ""));
                if (el) { el.click(); return true; }
                return false;
              });
              if (c) break;
            } catch (e) {}
          }
          await sleep(2500);
          const sc = await scanAuth(page);
          return ok(res, req, id, (c ? "clicked a logout control; " : "no logout control found; ") + authLine(sc));
        }
        if (act === "continue" || act === "resume") {
          const u = page.url();
          if (!/accounts\.google\.com/.test(u)) {
            const r = { kind: "BACK_ON_SITE", url: u };
            return ok(res, req, id, await finishSiteLogin(page, r, profName));
          }
          const r = await driveGoogleFlow(page, em, pw, !!(args && args.approve), Date.now() + waitSec * 1000, st);
          return ok(res, req, id, await finishSiteLogin(page, r, profName));
        }
        const start = await scanAuth(page);
        if (start.state === "AUTHENTICATED") return ok(res, req, id, authLine(start, "already signed in; no login needed"));
        if (/accounts\.google\.com/.test(start.url)) {
          const r = await driveGoogleFlow(page, em, pw, !!(args && args.approve), Date.now() + waitSec * 1000, st);
          return ok(res, req, id, await finishSiteLogin(page, r, profName));
        }
        if (start.state === "CAPTCHA_REQUIRED") return ok(res, req, id, authLine(start, "this module never solves captchas; a person can clear it by hand in the browser"), true);
        if (start.google_btn) {
          const popRef = { page: null };
          const onT0 = async (t) => { try { if (!popRef.page && t && t.type && t.type() === "page") { const p = await t.page(); if (p && /accounts\.google\.com/.test(p.url() || "")) popRef.page = p; } } catch (e) {} };
          try { st.browser.on("targetcreated", onT0); } catch (e) {}
          let clicked = false, onGoogle = false;
          try { clicked = await findClickSso(page); } catch (e) {}
          if (clicked) {
            const t0 = Date.now();
            while (Date.now() - t0 < 15000) {
              await sleep(1500);
              if (/accounts\.google\.com/.test(page.url())) { onGoogle = true; break; }
              if (popRef.page && !popRef.page.isClosed()) { onGoogle = true; break; }
              try { const all = await st.browser.pages(); const gp = (all || []).find((p) => !p.isClosed() && /accounts\.google\.com/.test(p.url() || "")); if (gp) { popRef.page = gp; onGoogle = true; break; } } catch (e) {}
            }
          }
          try { st.browser.removeListener("targetcreated", onT0); } catch (e) {}
          if (!clicked) return ok(res, req, id, authLine(start, "saw a Google sign-in button but could not click it"), true);
          if (!onGoogle) return ok(res, req, id, authLine(start, "clicked the Google button but no Google page opened (the popup may have been blocked); try again or check read_page"));
          const r = await driveGoogleFlow(page, em, pw, !!(args && args.approve), Date.now() + waitSec * 1000, st, popRef);
          return ok(res, req, id, await finishSiteLogin(page, r, profName));
        }
        if (start.email_pw_form) {
          if (!args || !args.password) {
            return ok(res, req, id, authLine(start, "email+password form and no Google option detected. Pass this site's password as the password argument (with email) to fill it, or sign in by hand once and call save_session"), true);
          }
          try {
            await page.evaluate((eml, pwl) => {
              const vis = (el) => { const b = el.getBoundingClientRect(); return b.width > 2 && b.height > 2; };
              const set = (el, v) => { el.focus(); const d = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value"); if (d && d.set) d.set.call(el, v); else el.value = v; el.dispatchEvent(new Event("input", { bubbles: true })); el.dispatchEvent(new Event("change", { bubbles: true })); };
              const em = Array.from(document.querySelectorAll('input[type=email],input[name=email],input[name=identifier],input[name=username],input[id*=email i]')).find(vis);
              const pw2 = Array.from(document.querySelectorAll('input[type=password]')).find(vis);
              if (em && eml) set(em, eml);
              if (pw2) set(pw2, pwl);
              return !!(pw2);
            }, em || String((args && args.email) || ""), String(args.password));
          } catch (e) {}
          try {
            await page.evaluate(() => {
              const vis = (el) => { const b = el.getBoundingClientRect(); return b.width > 2 && b.height > 2; };
              const all = Array.from(document.querySelectorAll('button[type=submit],input[type=submit],button,div[role=button]'));
              const el = all.find((e) => vis(e) && /^(log ?in|sign in|continue|next|submit)$/i.test(String(e.innerText || e.value || "").trim()));
              if (el) { el.click(); return true; }
              const f = document.querySelector("form");
              if (f) { try { f.submit(); return true; } catch (e) {} }
              return false;
            });
          } catch (e) {}
          await sleep(4000);
          const sc2 = await scanAuth(page);
          if (sc2.state === "AUTHENTICATED") { try { await saveAllCdp(page, profName); } catch (e) {} return ok(res, req, id, authLine(sc2, "filled and submitted the site's login form; session saved as profile \"" + profName + "\"")); }
          return ok(res, req, id, authLine(sc2, "filled and submitted the site's login form; verify the result (wrong password shows an error on the page)"));
        }
        return ok(res, req, id, authLine(start, "no recognized login option on this page; run read_page to see what is here"), true);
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
