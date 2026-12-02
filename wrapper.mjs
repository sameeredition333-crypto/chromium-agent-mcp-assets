// Chromium AI Agent — hosted MCP handler (streamable HTTP, stateless).
// Deps are provided by the stub via globalThis.__deps (imported where
// resolution works); the core is fetched from checksummed GitHub chunks and
// required through createRequire. Failures come back as JSON with a probe.
import { createRequire } from "node:module";
const nodeRequire = createRequire(import.meta.url);

const CORE_SHA = "7e08b478d7bb61a8db66b63973087137bf8bc1883a7fec6578c7d67b6d191972";
const CORE_BASE = "https://raw.githubusercontent.com/sameeredition333-crypto/chromium-agent-mcp-assets/main/core.c";
const CORE_PARTS = 5;

let core = null, loadErr = null;
async function loadCore() {
  if (core || loadErr) return;
  try {
    let puppeteer, chromium;
    if (globalThis.__deps) {
      ({ puppeteer, chromium } = globalThis.__deps);
    } else {
      const pp = await import("puppeteer-core");
      puppeteer = pp.default ?? pp;
      const cm = await import("@sparticuz/chromium-min");
      chromium = cm.default ?? cm;
      if (chromium && chromium.default) chromium = chromium.default;
      globalThis.__deps = { puppeteer, chromium };
    }
    const parts = [];
    for (let i = 0; i < CORE_PARTS; i++) {
      const r = await fetch(CORE_BASE + i + "?v=6");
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
    const probe = { task: [], nmExists: false, nmList: [] };
    try { probe.task = fs.readdirSync("/var/task").slice(0, 30); } catch (_) {}
    try { probe.nmExists = fs.existsSync("/var/task/node_modules"); if (probe.nmExists) probe.nmList = fs.readdirSync("/var/task/node_modules").slice(0, 25); } catch (_) {}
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
