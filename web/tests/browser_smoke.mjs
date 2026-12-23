import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { chromium } from "playwright-core";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const webRoot = path.resolve(__dirname, "..");

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".wasm": "application/wasm",
  ".ts": "text/plain; charset=utf-8",
};

function startStaticServer(rootDir) {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      const reqUrl = (req.url || "/").split("?")[0];
      const rel = path.normalize(reqUrl).replace(/^(\.\.[/\\])+/, "").replace(/^[/\\]+/, "");
      const filePath = path.resolve(rootDir, rel);
      if (!filePath.startsWith(rootDir) || !fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
        res.writeHead(404);
        res.end("Not found");
        return;
      }
      const ext = path.extname(filePath);
      res.writeHead(200, { "Content-Type": MIME_TYPES[ext] || "application/octet-stream" });
      fs.createReadStream(filePath).pipe(res);
    });
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolve({ server, port: addr.port });
    });
  });
}

async function main() {
  const { server, port } = await startStaticServer(webRoot);
  const browser = await chromium.launch({ headless: true });

  try {
    const page = await browser.newPage();
    const allRequests = [];
    page.on("request", (req) => {
      allRequests.push({ url: req.url(), method: req.method() });
    });

    const pageErrors = [];
    page.on("pageerror", (err) => pageErrors.push(String(err)));

    await page.goto(`http://127.0.0.1:${port}/tests/smoke.html`, {
      waitUntil: "networkidle",
    });

    await page.waitForFunction(
      () => window.__smokeReady === true || typeof window.__smokeError === "string",
      { timeout: 30_000 },
    );

    const initErr = await page.evaluate(() => window.__smokeError || null);
    assert.equal(initErr, null, `Smoke page failed during init: ${initErr}`);

    const loadRequestCount = allRequests.length;
    assert.ok(loadRequestCount >= 4, `Expected page + module + wasm + bundle loads, got ${loadRequestCount}`);

    const summary = await page.evaluate(() => window.__runUtopiaSuite());
    assert.equal(summary.total, 5);
    assert.equal(summary.passed, 5, `Browser smoke failures: ${JSON.stringify(summary.failures)}`);
    assert.equal(summary.failures.length, 0);

    const domMatches = await page.locator("#results li[data-match='true']").count();
    assert.equal(domMatches, 5);

    const evalRequests = allRequests.slice(loadRequestCount);
    assert.equal(
      evalRequests.length,
      0,
      `Evaluation triggered unexpected network request(s): ${JSON.stringify(evalRequests)}`,
    );
    assert.equal(pageErrors.length, 0, `Page errors occurred: ${JSON.stringify(pageErrors)}`);

    console.log(
      `BROWSER_SMOKE_PASS cases_passed=${summary.passed}/${summary.total} ` +
        `load_requests=${loadRequestCount} eval_requests=${evalRequests.length} ` +
        `bundle_sha256=${summary.bundleSha256}`,
    );
  } finally {
    await browser.close();
    server.close();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
