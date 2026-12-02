// Chromium AI Agent - hosted MCP handler (streamable HTTP, stateless) v8.
// Loads the checksummed core from GitHub chunks (5 parts, ?v=8) and adds on top:
//  - persistent session profiles: save_session / load_session / list_sessions tools
//  - auto-restore of saved logins on open_url, auto-save on close_browser and
//    after submitted form fills (cookies encrypted AES-256-GCM with SESSION_SECRET
//    or a fallback key; stored in the private chromium-agent-mcp-state GitHub repo
//    when GITHUB_TOKEN is set in the project env, else /tmp on this instance)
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
    const src = Buffer.from(b64, "base64").toString("utf8");
    if (!/^[\x20-\x7e\n\r\t]*$/.test(src.slice(0, 400))) throw new Error("reassembly looks wrong (non-ascii head)");
    const { createHash } = await import("node:crypto");
    const sha = createHash("sha256").update(src).digest("hex");
    if (sha !== CORE_SHA) throw new Error(`core sha mismatch: got ${sha}, want ${CORE_SHA}`);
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
  "access-control-allow-headers": "content-type, mcp-session-id, mcp-protocol-version, accept, authorization"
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
      return core(req, res);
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
