// Chromium AI Agent - hosted MCP handler (streamable HTTP, stateless) v9.2. LOCKED: when AGENT_TOKEN is set in the Vercel project env, every call must carry it as header "x-agent-key" (or Bearer, or ?key=). This keeps saved logins (Google etc.) private to the key holder.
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

const CORE_SHA = "1fac1dfd8c3bcfd7c04cd1a47dadbe6026a072b00de3580ea4583c8631d515c4";
const CORE_BASE = "https://raw.githubusercontent.com/sameeredition333-crypto/chromium-agent-mcp-assets/main/core.c";
const CORE_PARTS = 5;
const STATE_API = "https://api.github.com/repos/sameeredition333-crypto/chromium-agent-mcp-state/contents/profiles";
const CACHE_BUST = "8";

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
    description: "Log the browser into your Google account so Gmail, Drive, Meet, Calendar and every Sign-in-with-Google button on any site use it. Reads GOOGLE_EMAIL and GOOGLE_PASSWORD from the Vercel project env. Handles Google's phone approval: reports the number to tap on your phone, then finishes when you approve. If Google asks for an SMS code, call again with code. Never paste the password in chat.",
    inputSchema: { type: "object", properties: { email: { type: "string" }, password: { type: "string" }, code: { type: "string" } } }
  }
];

async function listProfiles() {
  if (process.env.GITHUB_TOKEN) {
    try {
      const r = await fetch(STATE_API, { headers: { Authorization: "Bearer " + process.env.GITHUB_TOKEN, "User-Agent": "chromium-agent" } });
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
    const dir = "/tmp/chromium-agent-profiles";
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
          if (s && s.page && globalThis.__profSave) await globalThis.__profSave(args.name || "default");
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
                try { await s.page.reload({ waitUntil: "domcontentloaded", timeout: 30000 }); } catch (e) {}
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
        const s = globalThis.__sess;
        if (!s || !s.page) return ok(res, req, id, "no browser page open; call open_url first, then google_login", true);
        const page = s.page;
        const em = String((args && args.email) || process.env.GOOGLE_EMAIL || "").trim();
        const pw = String((args && args.password) || process.env.GOOGLE_PASSWORD || "").trim();
        if (!em || !pw) return ok(res, req, id, "Google login needs the account set once in the Vercel project env (dashboard > this project > Settings > Environment Variables): GOOGLE_EMAIL and GOOGLE_PASSWORD. Never paste the password in chat. Then call google_login again.", true);
        const readBody = async () => { try { return await page.evaluate(() => document.body.innerText.slice(0, 2200)); } catch (e) { return ""; } };
        const isG = (u) => /accounts\.google\.com/.test(u || "");
        const resumed = isG(page.url());
        if (!resumed) {
          try { await page.goto("https://accounts.google.com/ServiceLogin?continue=https%3A%2F%2Fmyaccount.google.com&hl=en", { waitUntil: "domcontentloaded", timeout: 20000 }); } catch (e) {}
          await sleep(2000);
        }
        const deadline = Date.now() + 40000;
        const wait = () => { const left = deadline - Date.now(); return left > 3000 ? sleep(3000) : sleep(Math.max(500, left)); };
        while (Date.now() < deadline) {
          const u = page.url();
          const body = await readBody();
          const low = body.toLowerCase();
          if (!isG(u)) {
            try { await globalThis.__profSave("google"); } catch (e) {}
            try { await globalThis.__profSave("default"); } catch (e) {}
            return ok(res, req, id, "logged in to Google as " + em + " (now on " + u + "). Gmail, Drive, Meet and Calendar all open with this account in this browser now, and every Sign-in-with-Google button on any website uses it. Saved as profiles \"google\" and \"default\" so future sessions open logged in.");
          }
          if (/wrong password|couldn'?t sign you in|couldn't find your google account/.test(low))
            return ok(res, req, id, "Google rejected the sign-in: " + body.replace(/\s+/g, " ").slice(0, 200) + " Check the password saved in the project env (an App Password avoids most of this).", true);
          if (/v3\/signin\/identifier/.test(u)) {
            const eIn = await page.$('input[type="email"]');
            if (eIn) {
              try { await eIn.click({ clickCount: 3 }); } catch (e) {}
              await eIn.type(em, { delay: 30 });
              try { await page.click("#identifierNext"); } catch (e) {}
              await wait(); continue;
            }
          }
          if (/v3\/signin\/pwd/.test(u)) {
            const pIn = await page.$('input[type="password"]');
            if (pIn) {
              try { await pIn.click({ clickCount: 3 }); } catch (e) {}
              await pIn.type(pw, { delay: 30 });
              try { await page.click("#passwordNext"); } catch (e) {}
              await wait(); continue;
            }
          }
          if (args && args.code) {
            const cIn = await page.$('input[type="tel"], input[id="idvPin"], input[name="idvPin"]');
            if (cIn) {
              await cIn.type(String(args.code), { delay: 30 });
              try { await page.click("#idvPreregisteredPhoneNext"); } catch (e) { try { await page.keyboard.press("Enter"); } catch (e2) {} }
              await wait(); continue;
            }
          }
          const promptHit = /tap yes|did you just try|google sent a notification|check notifications|check your google|verify it'?s you|confirm it'?s you/i.test(body);
          if (promptHit) {
            const nums = body.match(/\b\d{1,3}\b/g) || [];
            const num = nums.length ? nums[nums.length - 1] : null;
            if (!resumed) {
              return ok(res, req, id, "Google is asking you to approve this sign-in on your phone. On your phone: tap Yes on the Google notification, then tap the number " + (num || "shown on the sign-in screen") + " (the same number is on the sign-in screen). The moment you do, say \"check google login\" and I will finish the sign-in.");
            }
            await wait(); continue;
          }
          if (/2-step|verification code|enter the code|verify your phone/i.test(low) && low.length > 60) {
            return ok(res, req, id, "Google is showing a verification step: " + body.replace(/\s+/g, " ").slice(0, 280) + " If it asks for a code, tell me the code and I will call google_login again with it.", true);
          }
          await wait();
        }
        return ok(res, req, id, (resumed ? "still waiting on the phone approval" : "Google sign-in did not finish in the time window") + " (now on " + page.url() + "). Approve the prompt on your phone, then say \"check google login\".", true);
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
        const fake = { body: JSON.stringify({ jsonrpc: "2.0", id: 999000, method: "tools/call", params: { name: "open_url", arguments: { url: globalThis.__lastUrl } } }), headers: {} };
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
