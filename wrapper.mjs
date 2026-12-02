// Chromium AI Agent — hosted MCP handler (streamable HTTP, stateless).
// Deps load via dynamic import() (Vercel's runtime blocks require() of ESM),
// the core is fetched from checksummed GitHub chunks and required through
// createRequire. Failures come back as JSON with a filesystem probe.
import { createRequire } from "node:module";
const nodeRequire = createRequire(import.meta.url);

const CORE_SHA = "885bb3f5a2168a98c1e77a8605edf7b83891a001ce2ae3eb9cbe20b775b9b650";
const CORE_BASE = "https://raw.githubusercontent.com/sameeredition333-crypto/chromium-agent-mcp-assets/main/core.c";
const CORE_PARTS = 3;

let core = null, loadErr = null;
async function loadCore() {
  if (core || loadErr) return;
  try {
    const pp = await import("puppeteer-core");
    const puppeteer = pp.default ?? pp;
    const cm = await import("@sparticuz/chromium-min");
    let chromium = cm.default ?? cm;
    if (chromium && chromium.default) chromium = chromium.default;
    globalThis.__deps = { puppeteer, chromium };
    const parts = [];
    for (let i = 0; i < CORE_PARTS; i++) {
      const r = await fetch(CORE_BASE + i);
      if (!r.ok) throw new Error("fetch core.c" + i + " -> HTTP " + r.status);
      parts.push(await r.text());
    }
    const buf = Buffer.from(parts.join("").replace(/\s+/g, ""), "base64");
    const { createHash } = await import("node:crypto");
    const sha = createHash("sha256").update(buf).digest("hex");
    if (sha !== CORE_SHA) throw new Error("core sha mismatch: got " + sha.slice(0, 20));
    const fs = await import("node:fs");
    fs.writeFileSync("/tmp/mcp-core.js", buf);
    core = nodeRequire("/tmp/mcp-core.js");
  } catch (e) {
    const fs = await import("node:fs");
    const probe = { task: [], nmExists: false, nmList: [], tmpNm: false };
    try { probe.task = fs.readdirSync("/var/task").slice(0, 30); } catch (_) {}
    try { probe.nmExists = fs.existsSync("/var/task/node_modules"); if (probe.nmExists) probe.nmList = fs.readdirSync("/var/task/node_modules").slice(0, 25); } catch (_) {}
    try { probe.tmpNm = fs.existsSync("/tmp/node_modules"); } catch (_) {}
    loadErr = String((e && e.stack) || e).slice(0, 600) + " | PROBE " + JSON.stringify(probe);
  }
}

export default async (req, res) => {
  try {
    await loadCore();
    res.setHeader("content-type", "application/json");
    if (loadErr || !core) { res.statusCode = 500; res.end(JSON.stringify({ loadError: loadErr })); return; }
    return await core(req, res);
  } catch (e) {
    try {
      res.statusCode = 500;
      res.setHeader("content-type", "application/json");
      res.end(JSON.stringify({ error: String((e && e.stack) || e).slice(0, 1500) }));
    } catch (_) {}
  }
};
