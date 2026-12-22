const assert = require("node:assert/strict");
const fs = require("node:fs");
const { chromium } = require("playwright");

const username = "host-viewer";
const hostPassword = "fixture-only-password";
const loginPassword = "fixture-browser-password";

async function verifyTarget(browser, target) {
  const origin = `http://${target.authority}`;
  const contextPath = target.contextPath || "";
  const basePath = `${contextPath}/mapinboot`;
  const baseUrl = `${origin}${contextPath}`;
  const context = await browser.newContext({
    httpCredentials: { username, password: hostPassword, send: "always" }
  });
  const page = await context.newPage();
  page.setDefaultTimeout(60000);
  const requests = [];
  const responses = [];
  const workers = [];
  const pageErrors = [];
  const consoleErrors = [];
  const diagnosticAuthorization = [];
  let loginFormAction = null;
  page.on("request", (request) => requests.push(request.url()));
  page.on("response", (response) => responses.push({ url: response.url(), status: response.status(), type: response.headers()["content-type"] || "" }));
  page.on("worker", (worker) => workers.push(worker.url()));
  page.on("pageerror", (error) => pageErrors.push(error.message));
  page.on("console", (message) => {
    if (message.type() === "error") consoleErrors.push(message.text());
  });

  const hostSecurity = await page.goto(`${baseUrl}/host/secure`, { waitUntil: "domcontentloaded" });
  assert.equal(hostSecurity.status(), 200, `${target.name}: browser HOST authentication`);
  assert.match(await page.locator("body").innerText(), /BOOT-COMPATIBILITY-HOST-SECURE/,
    `${target.name}: browser HOST role`);

  const entry = await page.goto(`${baseUrl}/mapinboot?state=a%2Fb`, { waitUntil: "domcontentloaded" });
  assert.equal(entry.status(), 200, `${target.name}: entry HTTP status`);
  let parsed = new URL(page.url());
  assert.equal(parsed.pathname, `${basePath}/`, `${target.name}: canonical entry path`);
  assert.equal(parsed.search, "?state=a%2Fb", `${target.name}: redirect query preservation`);

  if (target.authMode === "PASSWORD") {
    await page.locator("#login-form").waitFor();
    loginFormAction = await page.locator("#login-form").evaluate((form) => form.action);
    assert.equal(new URL(loginFormAction).pathname, `${basePath}/api/auth/login`,
      `${target.name}: login form context path`);
    await page.locator("#password").fill("invalid-fixture-password");
    const rejectedLogin = page.waitForResponse((response) =>
      response.url().endsWith("/api/auth/login") && response.request().method() === "POST");
    await page.locator("#submit-button").click();
    assert.equal((await rejectedLogin).status(), 401, `${target.name}: invalid SDK password`);

    await page.locator("#password").fill(loginPassword);
    const acceptedLogin = page.waitForResponse((response) =>
      response.url().endsWith("/api/auth/login") && response.request().method() === "POST");
    await page.locator("#submit-button").click();
    assert.equal((await acceptedLogin).status(), 200, `${target.name}: valid SDK password`);
    await page.locator("[data-ui-shell]").waitFor();
  } else {
    await page.locator("[data-ui-shell]").waitFor();
  }

  await page.waitForFunction(() => {
    const logo = document.querySelector(".header-logo");
    return Boolean(logo && logo.complete);
  });
  const mainResources = await page.evaluate(() => {
    const logo = document.querySelector(".header-logo");
    return {
      logoLoaded: Boolean(logo && logo.complete && logo.naturalWidth > 0),
      logoUrl: logo?.currentSrc || null,
      stylesheet: document.querySelector('link[rel="stylesheet"]')?.href || null,
      scriptCount: document.scripts.length
    };
  });
  const logoResponse = responses.find((item) => item.url === mainResources.logoUrl);
  assert.equal(mainResources.logoLoaded, true,
    `${target.name}: logo load (url=${mainResources.logoUrl}, status=${logoResponse?.status})`);
  assert.ok(mainResources.stylesheet && mainResources.stylesheet.startsWith(`${origin}${basePath}/`),
    `${target.name}: stylesheet context path`);
  if (target.authMode === "PASSWORD") {
    for (const path of ["/login.css", "/login.js"]) {
      assert.ok(responses.some((item) => item.url === `${origin}${basePath}${path}` && item.status === 200),
        `${target.name}: login response ${basePath}${path}`);
    }
  }

  const api = await page.evaluate(async () => {
    const [authResponse, statusResponse, snapshotResponse] = await Promise.all([
      fetch("api/auth/status", { credentials: "same-origin", headers: { Accept: "application/json" } }),
      fetch("api/status", { credentials: "same-origin", headers: { Accept: "application/json" } }),
      fetch("api/snapshot", { credentials: "same-origin", headers: { Accept: "application/json" } })
    ]);
    return {
      auth: { status: authResponse.status, body: await authResponse.json() },
      analysis: { status: statusResponse.status, body: await statusResponse.json() },
      snapshot: { status: snapshotResponse.status, body: await snapshotResponse.json() }
    };
  });
  assert.equal(api.auth.status, 200, `${target.name}: authentication status API`);
  assert.equal(api.auth.body.authenticated, true, `${target.name}: authenticated SDK session`);
  assert.equal(api.analysis.status, 200, `${target.name}: status API`);
  assert.ok(api.analysis.body.currentInstanceId, `${target.name}: current analysis instance`);
  assert.equal(api.snapshot.status, 200, `${target.name}: snapshot API`);
  assert.ok(api.snapshot.body.instanceId, `${target.name}: snapshot instance`);
  await page.waitForFunction(() => window.MapInBootUi?.state?.status?.currentInstanceId);
  const appInstanceId = await page.evaluate(() => window.MapInBootUi.state.status.currentInstanceId);
  assert.equal(api.analysis.body.currentInstanceId, appInstanceId, `${target.name}: read-only API instance stability`);

  await page.waitForFunction(() => window.MapInBootUi
    && window.MapInBootUi.state
    && window.MapInBootUi.state.graph
    && Array.isArray(window.MapInBootUi.state.graph.nodes)
    && window.MapInBootUi.state.graph.nodes.length > 0);
  const layout = await page.evaluate(async () => {
    const result = await window.MapInBootLayout.layout(window.MapInBootUi.state.graph);
    const positions = Object.values(result.positions || {});
    return {
      width: result.width,
      height: result.height,
      positions: positions.length,
      finiteCoordinates: positions.length > 0 && positions.every((point) => Number.isFinite(point.x) && Number.isFinite(point.y))
    };
  });
  assert.ok(layout.width > 0 && layout.height > 0, `${target.name}: ELK layout dimensions`);
  assert.ok(layout.positions > 0 && layout.finiteCoordinates, `${target.name}: actual layout coordinates`);

  if (target.develop) {
    const diagnosticApiEntry = await context.request.get(`${baseUrl}/mapinboot/test?state=a%2Fb`);
    assert.equal(diagnosticApiEntry.status(), 200, `${target.name}: development diagnostic API context`);
    const hostAuthorization = `Basic ${Buffer.from(`${username}:${hostPassword}`).toString("base64")}`;
    await page.route(`${origin}${basePath}/test**`, async (route) => {
      const headers = await route.request().allHeaders();
      const authorizedHeaders = { ...headers, authorization: hostAuthorization };
      diagnosticAuthorization.push(Boolean(authorizedHeaders.authorization));
      await route.continue({ headers: authorizedHeaders });
    });
    const reportResponsePromise = page.waitForResponse((response) =>
      new URL(response.url()).pathname === `${basePath}/test/api/report` && response.status() === 200);
    const diagnostic = await page.goto(`${baseUrl}/mapinboot/test?state=a%2Fb`, { waitUntil: "domcontentloaded" });
    assert.equal(diagnostic.status(), 200,
      `${target.name}: development diagnostic page (url=${page.url()}, hostAuthorization=${diagnosticAuthorization.at(-1)})`);
    parsed = new URL(page.url());
    assert.equal(parsed.pathname, `${basePath}/test/`, `${target.name}: diagnostic canonical path`);
    assert.equal(parsed.search, "?state=a%2Fb", `${target.name}: diagnostic query preservation`);
    await page.locator(".brand").waitFor();
    const diagnosticReportResponse = await reportResponsePromise;
    const diagnosticReport = await diagnosticReportResponse.json();
    assert.ok(diagnosticReport.phase, `${target.name}: diagnostic report payload`);
    for (const path of [
      "/test/assets/development-diagnostic.css",
      "/test/assets/development-diagnostic.js",
      "/test/api/report"
    ]) {
      assert.ok(responses.some((item) => item.url === `${origin}${basePath}${path}` && item.status === 200),
        `${target.name}: diagnostic response ${basePath}${path}`);
    }
    assert.equal(diagnosticAuthorization.at(-1), true, `${target.name}: HOST role header on diagnostic page`);
    const diagnosticSnapshot = await page.evaluate(async () => {
      const response = await fetch("../api/snapshot", { credentials: "same-origin" });
      return { status: response.status, body: await response.json() };
    });
    assert.equal(diagnosticSnapshot.status, 200, `${target.name}: diagnostic snapshot path`);
    assert.ok(diagnosticSnapshot.body.instanceId, `${target.name}: diagnostic snapshot payload`);
    await page.goto(`${baseUrl}/mapinboot/`, { waitUntil: "domcontentloaded" });
    await page.locator("[data-ui-shell]").waitFor();
    await page.locator("#logout-button").waitFor({ state: "visible" });
    const logout = page.waitForResponse((response) =>
      response.url().endsWith("/api/auth/logout") && response.request().method() === "POST");
    await page.locator("#logout-button").click();
    assert.equal((await logout).status(), 204, `${target.name}: SDK logout`);
    await page.locator("#login-form").waitFor();
    assert.equal(new URL(page.url()).pathname, `${basePath}/`, `${target.name}: logout redirect context`);
  } else {
    const diagnosticResponse = await context.request.get(`${baseUrl}/mapinboot/test/`);
    assert.equal(diagnosticResponse.status(), 404, `${target.name}: develop-only route`);
  }

  const contextPrefix = `${basePath}/`;
  const sdkPaths = [
    "/app.css", "/assets/mapinboot_logo_transparent.png", "/vendor/elk-api.js", "/graph-flow.js",
    "/request-flow-animation.js", "/graph-standard-filters.js", "/graph-renderer.js", "/layout-client.js",
    "/graph-navigation.js", "/graph-inspector.js", "/spotlight.js", "/app.js", "/vendor/elk-worker.min.js",
    "/api/auth/status", "/api/status", "/api/snapshot"
  ];
  const paths = requests.map((url) => new URL(url).pathname);
  for (const path of sdkPaths) {
    assert.ok(paths.includes(`${basePath}${path}`), `${target.name}: request ${basePath}${path}`);
  }
  for (const path of paths.filter((item) => item.includes("/mapinboot"))) {
    assert.ok(path === basePath || path.startsWith(contextPrefix), `${target.name}: unintended root request ${path}`);
  }
  const elkWorkerUrl = `${origin}${basePath}/vendor/elk-worker.min.js`;
  const layoutWorkerUrl = `${origin}${basePath}/layout-client.js`;
  assert.ok(workers.includes(elkWorkerUrl), `${target.name}: ELK worker execution`);
  assert.ok(workers.includes(layoutWorkerUrl), `${target.name}: layout worker execution`);
  for (const url of [elkWorkerUrl, layoutWorkerUrl, `${origin}${basePath}/graph-flow.js`]) {
    assert.ok(responses.some((item) => item.url === url && item.status === 200),
      `${target.name}: worker resource response ${url}`);
  }
  const hostMarker = await context.request.get(`${baseUrl}/host/marker`);
  assert.equal(hostMarker.status(), 200, `${target.name}: host REST`);
  assert.equal((await hostMarker.json()).marker, "BOOT-COMPATIBILITY-HOST-READY");
  const jsp = await context.request.get(`${baseUrl}/host/view`);
  assert.equal(jsp.status(), 200, `${target.name}: host JSP`);
  assert.match(await jsp.text(), /BOOT-COMPATIBILITY-HOST-READY/);
  const relevantConsoleErrors = consoleErrors.filter((message) =>
    /worker|mapinboot|networkerror|failed to fetch|404/i.test(message));
  assert.deepEqual(pageErrors, [], `${target.name}: page exceptions`);
  assert.deepEqual(relevantConsoleErrors, [], `${target.name}: worker/path console errors`);

  const report = {
    name: target.name,
    canonicalUrl: `${basePath}/?state=a%2Fb`,
    authMode: target.authMode,
    mainResources,
    api: {
      authMode: api.auth.body.mode,
      phase: api.analysis.body.phase,
      currentInstanceId: api.analysis.body.currentInstanceId,
      snapshotInstanceId: api.snapshot.body.instanceId,
      loginFormAction
    },
    layout,
    workers: workers.map((url) => new URL(url).pathname),
    requestCount: requests.length,
    responseCount: responses.length,
    diagnostic: Boolean(target.develop),
    diagnosticHostAuthorizationAdded: target.develop ? diagnosticAuthorization.at(-1) : null,
    diagnosticResources: target.develop ? ["css", "js", "report", "snapshot"] : [],
    hostRest: true,
    hostJsp: true
  };
  await context.close();
  return report;
}

async function main() {
  const targets = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
  const browser = await chromium.launch({ headless: true, args: ["--no-sandbox"] });
  try {
    const reports = [];
    for (const target of targets) reports.push(await verifyTarget(browser, target));
    process.stdout.write(`BROWSER_SMOKE_PASS ${JSON.stringify(reports)}\n`);
  } finally {
    await browser.close();
  }
}

main().catch((error) => {
  process.stderr.write(`${error.stack || error.message}\n`);
  process.exitCode = 1;
});
