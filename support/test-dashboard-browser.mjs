// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { createHash, randomBytes, X509Certificate } from "node:crypto";
import { closeSync, mkdtempSync, mkdirSync, openSync, readFileSync, rmSync, statSync, unlinkSync, writeFileSync } from "node:fs";
import { get } from "node:https";
import { createServer } from "node:net";
import { homedir, tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { setTimeout as pause } from "node:timers/promises";

const [api, browser = "chromium"] = process.argv.slice(2);
assert(api && process.argv.length <= 4, "usage: node support/test-dashboard-browser.mjs API_BINARY [CHROMIUM]");
assert(process.getuid?.() > 0, "run the fixture and Chromium sandbox as an ordinary Linux user");
const legacyTrust = statSync(join(homedir(), ".pki", "nssdb"), { throwIfNoEntry: false });
assert(!legacyTrust?.isDirectory(), "use a test account without a legacy Chromium NSS database");

function command(file, args, options = {}) {
  const result = spawnSync(file, args, { ...options, timeout: 10000 });
  assert.equal(result.status, 0, result.error?.message ?? String(result.stderr));
  return String(result.stdout);
}

async function until(description, read) {
  const deadline = Date.now() + 12000;
  do {
    const value = await read();
    if (value) return value;
    await pause(75);
  } while (Date.now() < deadline);
  assert.fail(description);
}

async function freePort() {
  const socket = createServer();
  await new Promise((ready, reject) => socket.listen(0, "127.0.0.1", ready).once("error", reject));
  const { port } = socket.address();
  await new Promise((ready, reject) => socket.close(error => error ? reject(error) : ready()));
  return port;
}

const version = command(browser, ["--version"]).match(/(?:Chromium|Chrome) (\d+)\./);
assert(version && Number(version[1]) >= 146, "Chromium 146 or later is required for the private NSS database");
const scratch = mkdtempSync(join(tmpdir(), "phantowd-browser-"));
const children = [];
const sockets = [];
try {
  const state = join(scratch, "state");
  const cert = join(scratch, "cert.pem");
  const key = join(scratch, "key.pem");
  const replacementCert = join(scratch, "replacement-cert.pem");
  const replacementKey = join(scratch, "replacement-key.pem");
  const issuer = join(scratch, "issuer.pem");
  const issuerKey = join(scratch, "issuer-key.pem");
  const request = join(scratch, "leaf.csr");
  const extensions = join(scratch, "leaf.cnf");
  const browserData = join(scratch, "browser-data");
  const nss = join(browserData, "pki", "nssdb");
  const credentials = { username: "browser-admin", password: randomBytes(24).toString("base64url") };
  mkdirSync(state, { mode: 0o700 });
  const stateFD = openSync(state, "r");
  try {
    command(resolve(api), ["--provision-administrator"], {
      input: JSON.stringify(credentials), stdio: ["pipe", "ignore", "pipe", stateFD],
    });
  } finally {
    closeSync(stateFD);
  }
  const ecKey = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"];
  command("openssl", ["req", "-x509", ...ecKey, "-days", "1", "-subj", "/CN=PhantoWD HTTPS fixture",
    "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0", "-addext", "keyUsage=critical,keyCertSign",
    "-keyout", issuerKey, "-out", issuer]);
  writeFileSync(extensions, "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n" +
    "extendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\n");
  function issueCertificate(certFile, keyFile, serial, days) {
    command("openssl", ["req", "-new", ...ecKey, "-subj", "/CN=127.0.0.1", "-keyout", keyFile, "-out", request]);
    command("openssl", ["x509", "-req", "-in", request, "-CA", issuer, "-CAkey", issuerKey, "-set_serial", serial,
      "-days", days, "-extfile", extensions, "-out", certFile]);
    return new X509Certificate(readFileSync(certFile));
  }
  const certificate = issueCertificate(cert, key, "1", "1");
  const replacement = issueCertificate(replacementCert, replacementKey, "2", "2");
  assert.notDeepEqual(certificate.publicKey.export({ type: "spki", format: "der" }),
    replacement.publicKey.export({ type: "spki", format: "der" }), "replacement certificate reused the key");
  unlinkSync(issuerKey);
  const ca = readFileSync(issuer);
  const expiry = identity => new Date(identity.validTo).toISOString().slice(0, 19).replace("T", " ");
  mkdirSync(nss, { recursive: true, mode: 0o700 });
  const database = ["-d", `sql:${nss}`];
  command("certutil", ["-N", ...database, "--empty-password"]);
  const listen = `127.0.0.1:${await freePort()}`;
  const origin = `https://${listen}`;

  function start(file, args, options) {
    const child = spawn(file, args, { ...options, detached: true, stdio: ["ignore", "ignore", "inherit"] });
    const done = new Promise(ready => {
      child.once("exit", ready);
      child.once("error", error => { console.error(error.message); ready(); });
    });
    children.push({ child, done });
    return child;
  }

  async function startManagement(certFile, keyFile, identity) {
    const server = start(resolve(api), [], { env: {
      PATH: process.env.PATH, PHANTOWD_STATE_DIR: state, PHANTOWD_LISTEN_ADDR: listen,
      PHANTOWD_PUBLIC_ORIGIN: origin, PHANTOWD_TLS_CERT_FILE: certFile, PHANTOWD_TLS_KEY_FILE: keyFile,
    } });
    await until("management HTTPS did not serve the expected certificate", () => new Promise(ready => {
      assert.equal(server.exitCode, null, "management process exited");
      get(`${origin}/healthz`, { ca, agent: false, timeout: 750 }, response => {
        response.resume();
        ready(response.statusCode === 200 && response.socket.authorized &&
          response.socket.getPeerCertificate().fingerprint256 === identity.fingerprint256);
      }).on("error", () => ready(false)).on("timeout", function () { this.destroy(); });
    }));
    return server;
  }
  const server = await startManagement(cert, key, certificate);

  async function connectDevTools(url) {
    const socket = new WebSocket(url);
    sockets.push(socket);
    await new Promise((ready, reject) => {
      socket.addEventListener("open", ready, { once: true });
      socket.addEventListener("error", reject, { once: true });
      AbortSignal.timeout(4000).addEventListener("abort", () => reject(new Error("DevTools connection timed out")));
    });
    let sequence = 0;
    const pending = new Map();
    socket.addEventListener("message", ({ data }) => {
      const reply = JSON.parse(data);
      pending.get(reply.id)?.(reply);
    });
    return async (method, params = {}) => {
      const id = ++sequence;
      let timeout;
      try {
        const reply = await new Promise((ready, reject) => {
          timeout = setTimeout(() => reject(new Error(`DevTools command timed out: ${method}`)), 4000);
          pending.set(id, ready);
          socket.send(JSON.stringify({ id, method, params }));
        });
        assert(!reply.error, `${method}: ${reply.error?.message}`);
        return reply.result;
      } finally {
        clearTimeout(timeout);
        pending.delete(id);
      }
    };
  }
  async function openBrowser(label) {
    const profile = join(scratch, label);
    const chromium = start(browser, ["--headless=new", "--remote-debugging-port=0",
      `--user-data-dir=${profile}`, "--no-first-run", "--no-default-browser-check",
      "--disable-background-networking", "--disable-component-update", "--disable-sync", "--no-proxy-server",
      "about:blank"], { env: { ...process.env, TMPDIR: scratch, XDG_DATA_HOME: browserData,
        XDG_CACHE_HOME: join(browserData, "cache"), XDG_CONFIG_HOME: join(browserData, "config") } });
    const debugPort = await until("Chromium did not open its local DevTools endpoint", () => {
      assert.equal(chromium.exitCode, null, "Chromium exited");
      try { return readFileSync(join(profile, "DevToolsActivePort"), "utf8").split("\n")[0]; }
      catch (error) { if (error.code !== "ENOENT") throw error; }
    });
    const targets = await (await fetch(`http://127.0.0.1:${debugPort}/json/list`, { signal: AbortSignal.timeout(4000) })).json();
    const send = await connectDevTools(targets.find(target => target.type === "page").webSocketDebuggerUrl);
    return { chromium, debugPort, send };
  }
  const untrusted = await openBrowser("untrusted");
  const unknownIssuer = await untrusted.send("Page.navigate", { url: origin });
  assert.equal(unknownIssuer.errorText, "net::ERR_CERT_AUTHORITY_INVALID", "unknown issuer reached management");
  process.kill(-untrusted.chromium.pid, "SIGTERM");
  await until("untrusted Chromium did not exit", () =>
    untrusted.chromium.exitCode !== null || untrusted.chromium.signalCode !== null);
  command("certutil", ["-A", ...database, "-t", "C,,", "-n", "PhantoWD HTTPS fixture", "-i", issuer]);
  const { debugPort, send } = await openBrowser("trusted");
  const wrongName = await send("Page.navigate", { url: `https://localhost:${listen.split(":")[1]}` });
  assert.equal(wrongName.errorText, "net::ERR_CERT_COMMON_NAME_INVALID", "certificate accepted for the wrong name");
  async function evaluate(expression, target = send) {
    const result = await target("Runtime.evaluate", { expression, returnByValue: true });
    assert(!result.exceptionDetails, result.exceptionDetails?.exception?.description);
    return result.result.value;
  }
  async function pressEnter() {
    const key = { key: "Enter", code: "Enter", windowsVirtualKeyCode: 13, nativeVirtualKeyCode: 13 };
    await send("Input.dispatchKeyEvent", { type: "keyDown", text: "\r", unmodifiedText: "\r", ...key });
    await send("Input.dispatchKeyEvent", { type: "keyUp", ...key });
  }
  async function pressTab() {
    const key = { key: "Tab", code: "Tab", windowsVirtualKeyCode: 9, nativeVirtualKeyCode: 9 };
    await send("Input.dispatchKeyEvent", { type: "rawKeyDown", ...key });
    await send("Input.dispatchKeyEvent", { type: "keyUp", ...key });
  }
  async function visit(view) {
    await evaluate(`document.querySelector('[data-workspace-link="${view}"]').focus()`);
    await pressEnter();
    await until(`keyboard navigation did not open ${view}`, () => evaluate(
      `!document.querySelector('[data-workspace-view="${view}"]').hidden && document.activeElement.id === "page-title"`));
  }
  async function internet(offline) {
    const throughput = offline ? 0 : -1;
    await send("Network.emulateNetworkConditions", {
      offline, latency: 0, downloadThroughput: throughput, uploadThroughput: throughput,
    });
  }
  const snapshot = `document.querySelector("#observed-at")`;
  const status = `document.querySelector("#snapshot-status")`;
  await send("Network.enable");
  await send("Accessibility.enable");
  // The host can report no Internet access while local HTTPS still works.
  const connectionHint = offline => send("Network.overrideNetworkState", {
    offline, latency: 0, downloadThroughput: -1, uploadThroughput: -1,
  });
  await connectionHint(true);
  const page = await send("Page.navigate", { url: origin });
  assert(!page.errorText, page.errorText);
  await until("initial sign-in form is missing", () => evaluate(
    `document.querySelector("#auth-form")?.dataset.mode === "login" && document.querySelector("#dashboard-content").hidden`));
  assert(await evaluate("window.isSecureContext"));
  console.log("Chromium refused an unknown issuer and a wrong host, then reached management using the approved issuer");
  assert(await evaluate(`(() => {
    const username = document.querySelector("#auth-username");
    username.value = "invalid / username";
    return username.validity.patternMismatch;
  })()`), "the browser accepted a username outside the allowed characters");
  await evaluate(`document.querySelector("#auth-username").value = ${JSON.stringify(credentials.username)};
    document.querySelector("#auth-password").value = ${JSON.stringify(credentials.password)};
    document.querySelector("#auth-submit").focus();`);
  await pressEnter();
  assert.equal(await evaluate("navigator.onLine"), false, "local-only connection fixture is inactive");
  const currentSnapshot = () => evaluate(`!document.querySelector("#dashboard-content").hidden &&
    ${snapshot}.getAttribute("datetime")`);
  const before = await until("sign-in did not render a current snapshot", currentSnapshot).catch(async error => {
    const view = await evaluate(`JSON.stringify({
      focus: document.activeElement.id, status: ${status}.textContent,
      auth: document.querySelector("#auth-error").hidden ? "" : document.querySelector("#auth-error").textContent,
      invalid: [...document.querySelectorAll("#auth-form :invalid")].map(input => input.id),
    })`);
    throw new Error(`${error.message}: ${view}`);
  });
  assert.equal(await evaluate("document.activeElement.id"), "page-title", "keyboard sign-in lost its focus destination");
  assert.equal(await evaluate('document.querySelector("#tls-certificate-value").textContent'),
    `HTTPS certificate expires ${expiry(certificate)} UTC`, "the dashboard did not show the HTTPS certificate expiration");
  const executableSHA256 = createHash("sha256").update(readFileSync(resolve(api))).digest("hex");
  assert.equal(await evaluate('document.querySelector("#management-executable-value").textContent'),
    `Management executable SHA-256 ${executableSHA256}`);
  const availableStatus = await evaluate(`${status}.textContent`);
  const temperature = await evaluate(`(() => {
    const element = document.querySelector("#soc-temperature-value");
    const system = JSON.parse(supportSnapshot.serialize(Date.now())).observations.system;
    return { report: system.soc_temperature, text: element.textContent, hidden: element.hidden };
  })()`);
  const thermalLabels = {
    unavailable: "SoC temperature unavailable",
    "invalid-reading": "SoC temperature reading invalid",
    "ambiguous-zone": "SoC temperature sensor ambiguous",
    "not-applicable": "",
  };
  const sample = temperature.report;
  assert(sample, "the real system response did not include a thermal diagnostic");
  if (sample.status === "observed") {
    assert(Number.isInteger(sample.millicelsius));
    assert.equal(temperature.text, `SoC ${(sample.millicelsius / 1000).toFixed(1)} °C`);
  } else {
    assert(Object.hasOwn(thermalLabels, sample.status));
    assert.equal(temperature.text, thermalLabels[sample.status]);
    assert(!Object.hasOwn(sample, "millicelsius"));
  }
  assert.equal(temperature.hidden, temperature.text === "");
  const { cookies } = await send("Network.getCookies", { urls: [origin] });
  assert(cookies.some(cookie => cookie.httpOnly && cookie.secure && cookie.sameSite === "Strict"),
    "the browser did not store a strict, secure, HttpOnly session cookie");
  const { nodes } = await send("Accessibility.getFullAXTree");
  const refresh = nodes.find(node => node.role.value === "button" && node.name?.value === "Refresh NAS status");
  assert(refresh, "Refresh NAS status button missing from accessibility tree");
  assert(nodes.some(node => node.role.value === "status" && node.properties?.some(property =>
    property.name === "live" && property.value.value === "polite")), "live status missing from accessibility tree");
  assert(await evaluate(`document.querySelector("#preview-role-control").hidden &&
    document.querySelector('[data-workspace-view="technical"]').hidden &&
    document.querySelector('[data-workspace-link="overview"]').getAttribute("aria-current") === "page"`));
  await until("the live CPU and memory panel did not collect real samples", () => evaluate(
    `/^\\d+%$/.test(document.querySelector("#resource-cpu").textContent) &&
      /^\\d+%$/.test(document.querySelector("#resource-memory").textContent)`));

  await visit("storage");
  await pause(26_000);
  await evaluate(`(() => {
    const fetch = window.fetch;
    window.fetch = (input, options) => {
      if (input !== "/api/v1/system") return fetch(input, options);
      window.fetch = fetch;
      return new Promise((resolve, reject) => {
        window.resumeResourceSample = () => fetch(input, options).then(resolve, reject);
      });
    };
  })()`);
  await visit("overview");
  assert(await evaluate(`document.querySelector("#resource-cpu").textContent === "—" &&
    document.querySelector("#resource-memory").textContent === "—"`), "old resource readings remained visible after returning to Overview");
  await until("the first sample did not start when returning to Overview", () => evaluate("Boolean(window.resumeResourceSample)"));
  await evaluate("window.resumeResourceSample(); delete window.resumeResourceSample;");
  await until("memory did not update after resuming", () => evaluate(
    `/^\\d+%$/.test(document.querySelector("#resource-memory").textContent)`));
  assert.equal(await evaluate('document.querySelector("#resource-cpu").textContent'), "—",
    "CPU usage was calculated across the sampling gap");
  await until("a new CPU baseline was not collected after resuming", () => evaluate(
    `/^\\d+%$/.test(document.querySelector("#resource-cpu").textContent)`));
  console.log("Chromium cleared stale readings on return to Overview and waited for two new CPU samples");

  await evaluate(`const range = document.querySelector("#resource-range");
    range.value = "15"; range.dispatchEvent(new Event("change"));`);
  assert.match(await evaluate('document.querySelector("#cpu-chart").getAttribute("aria-label")'), /last 15 minutes/);

  for (const width of [390, 768, 1280]) {
    await send("Emulation.setDeviceMetricsOverride", { width, height: 900, deviceScaleFactor: 1, mobile: false });
    const layout = await evaluate(`({
      viewportWidth: window.innerWidth,
      contentWidth: document.documentElement.clientWidth,
      pageWidth: document.documentElement.scrollWidth,
      actions: ["#logout", "#refresh"].map(selector => {
        const { left, right } = document.querySelector(selector).getBoundingClientRect();
        return { left, right };
      }),
    })`);
    assert.equal(layout.viewportWidth, width);
    assert.equal(layout.pageWidth, layout.contentWidth, `dashboard scroll width at ${width}px`);
    assert(layout.actions.every(({ left, right }) => left >= 0 && right <= layout.contentWidth && right > left),
      `dashboard actions exceed the ${width}px viewport: ${JSON.stringify(layout.actions)}`);
  }

  const downloads = join(scratch, "downloads");
  mkdirSync(downloads, { mode: 0o700 });
  await send("Browser.setDownloadBehavior", { behavior: "allow", downloadPath: downloads });
  await send("Emulation.setDeviceMetricsOverride", { width: 390, height: 900, deviceScaleFactor: 1, mobile: false });

  const supportPath = join(downloads, "phantowd-sanitized-support-v1.json");
  async function readSupportDownload() {
    const bytes = await until("the browser did not finish saving the requested support file", () => {
      try {
        const partial = readFileSync(supportPath);
        assert(partial.byteLength <= 4096);
        // Chromium may create the final pathname before copying the blob.
        // The dashboard ends the pretty-printed JSON with an unindented brace.
        if (partial.subarray(-3).equals(Buffer.from("\n}\n"))) return partial;
      } catch (error) {
        if (error.code !== "ENOENT") throw error;
      }
    });
    unlinkSync(supportPath);
    assert(!bytes.includes(credentials.username) && !bytes.includes(credentials.password));
    const report = JSON.parse(bytes.toString("utf8"));
    assert.equal(report.format, "phantowd-sanitized-support");
    assert.equal(report.schema_version, 1);
    return report;
  }

  // The host fixture serves the exact embedded UI. Supply the separate
  // supervisor's volume reply, as exercised over real HTTPS by ARMv5 QEMU.
  await visit("storage");
  await until("initial capacity read did not settle", () => evaluate("volumeSpaceRequest === null"));
  await evaluate(`(() => {
    window.fixtureOriginalFetch = window.fetch;
    window.volumeReads = 0;
    window.fetch = (input, options) => {
      if (input !== "/api/v1/nas-services/volume-capacity") return window.fixtureOriginalFetch(input, options);
      window.volumeReads++;
      window.volumeSignal = options.signal;
      return new Promise(resolve => {
        window.releaseVolumeRead = (review = false) => resolve(review
          ? Response.json({ error: "volume_capacity_review_required" }, { status: 503 })
          : Response.json({ schema_version: 1, scope: "admitted-data-volumes",
          volumes: [
            { volume_id: "a" + "x".repeat(63), state: "space_available", available_bytes: "1152921504606846976", free_inodes: "29",
              total_bytes: "3458764513820540928", used_bytes: "1152921504606846976" },
            { volume_id: "data-b", state: "read_only", available_bytes: "1152921504606846976", free_inodes: "5",
              total_bytes: "2305843009213693952", used_bytes: "1152921504606846976" },
            { volume_id: "data-c", state: "no_free_inodes", available_bytes: "1152921504606846976", free_inodes: "0",
              total_bytes: "1152921504606846976", used_bytes: "0" },
          ] }));
      });
    };
    document.querySelector("#volume-space-load").focus();
  })()`);
  await pressEnter();
  await until("volume space read was not sent", () => evaluate("window.volumeReads === 1"));
  await pressEnter();
  assert.equal(await evaluate("window.volumeReads"), 1, "the pending volume check was sent twice");
  assert(await evaluate(`document.activeElement.id === "volume-space-load" &&
    document.activeElement.getAttribute("aria-disabled") === "true"`), "pending volume check lost focus or disabled state");
  await evaluate("window.releaseVolumeRead()");
  await until("volume space rows did not render", () => evaluate('document.querySelectorAll("#volume-space-results li").length === 3'));
  const volumeUI = await evaluate(`({
    focus: document.activeElement.id,
    pending: document.querySelector("#volume-space-load").hasAttribute("aria-disabled"),
    controls: document.querySelector("#volume-space-load").getAttribute("aria-controls"),
    status: document.querySelector("#volume-space-message").textContent,
    rows: [...document.querySelectorAll("#volume-space-results li")].map(row => ({
      name: row.querySelector("strong").textContent,
      capacity: row.querySelector("p").textContent,
      available: row.querySelector(".volume-status").textContent,
      percent: row.querySelector("meter").value,
    })),
    contentWidth: document.documentElement.clientWidth,
    pageWidth: document.documentElement.scrollWidth,
  })`);
  assert.equal(volumeUI.focus, "volume-space-load");
  assert.equal(volumeUI.pending, false);
  assert.equal(volumeUI.controls, "volume-space-results");
  assert.match(volumeUI.status, /^3 volumes checked at .+, 2 need attention\.$/);
  assert.deepEqual(volumeUI.rows, [
    { name: "a" + "x".repeat(63), capacity: "1 EiB used of 3 EiB", available: "1 EiB available", percent: 33.3 },
    { name: "data-b", capacity: "1 EiB used of 2 EiB", available: "Read only", percent: 50 },
    { name: "data-c", capacity: "0 bytes used of 1 EiB", available: "File limit reached", percent: 0 },
  ]);
  assert.match(await evaluate('document.querySelector("#volume-space-results li").getAttribute("title")'), /29 free file entries/);
  assert.equal(volumeUI.pageWidth, volumeUI.contentWidth, "long volume ID caused horizontal scrolling");
  const { root: volumeRoot } = await send("DOM.getDocument", { depth: 0 });
  for (const [selector, role] of [["#volume-space-results", "list"], ["#volume-space-message", "status"]]) {
    const { nodeId } = await send("DOM.querySelector", { nodeId: volumeRoot.nodeId, selector });
    const { nodes: volumeNodes } = await send("Accessibility.getPartialAXTree", { nodeId, fetchRelatives: false });
    const node = volumeNodes.find(entry => !entry.ignored && entry.role.value === role);
    assert(node, `${role} missing from the accessibility tree`);
    if (role === "status") {
      assert(node.properties?.some(property => property.name === "live" && property.value.value === "polite"),
        "volume status is missing its polite live announcement");
    }
  }
  await visit("overview");
  assert.equal(await evaluate('document.querySelector("#capacity-used").textContent'), "2 EiB used");
  assert.equal(await evaluate('document.querySelector("#capacity-total-size").textContent'), "of 6 EiB");
  assert.equal(await evaluate('document.querySelector("#capacity-meter").value'), 33.3);
  assert.equal(await evaluate('document.querySelector("#capacity-available").textContent'),
    "1 EiB available for new files · 2 volumes need attention");
  await visit("technical");
  await evaluate('document.querySelector("#skip-to-content").focus();');
  await pressEnter();
  assert.equal(await evaluate('document.activeElement.id === "page-title" && location.hash === "#technical"'), true);
  await evaluate('document.querySelector("#support-panel").open = true; document.querySelector("#support-download").focus();');
  await pressEnter();
  const volumeReport = await readSupportDownload();
  const dataVolumeSpace = volumeReport.observations.data_volume_space;
  assert(Number.isFinite(Date.parse(dataVolumeSpace.received_at)));
  assert.deepEqual(dataVolumeSpace, {
    counts: { space_available: 1, no_available_blocks: 0, no_free_inodes: 1, read_only: 1 },
    received_at: dataVolumeSpace.received_at,
  });
  assert(!JSON.stringify(volumeReport).includes("data-b") && !JSON.stringify(volumeReport).includes("1152921504606846976"));
  assert.equal(await evaluate("window.volumeReads"), 1, "support export triggered another volume read");
  await evaluate(`(() => {
    const now = performance.now.bind(performance);
    Object.defineProperty(performance, "now", { configurable: true, value: () => now() + 61_000 });
  })()`);
  try {
    await visit("overview");
    await until("returning to Overview did not refresh stale volume capacity", () => evaluate("window.volumeReads === 2"));
    await evaluate("window.releaseVolumeRead(true)");
    await until("stale capacity survived the storage review response", () => evaluate(`
      document.querySelector("#capacity-total").hidden && document.querySelector("#capacity-meter").hidden &&
      document.querySelector("#capacity-available").textContent === "Storage needs review before capacity can be shown."
    `));
  } finally {
    await evaluate("delete performance.now; PhantoWDWorkspace.markUnavailable();");
  }
  await visit("storage");
  await evaluate('document.querySelector("#support-panel").open = false; document.querySelector("#volume-space-load").focus();');
  await pressEnter();
  await until("manual volume read did not start after the review response", () => evaluate("window.volumeReads === 3"));
  await evaluate(`window.retiredVolume = { signal: window.volumeSignal, finish: window.releaseVolumeRead };
    document.querySelector("#refresh").focus()`);
  await pressEnter();
  await until("refresh did not retire the pending volume read and start a fresh read", () => evaluate(
    "window.retiredVolume.signal.aborted && window.volumeReads === 4 && !window.volumeSignal.aborted && snapshotController === null"));
  await evaluate("window.retiredVolume.finish(); delete window.retiredVolume;");
  assert(await evaluate(`document.querySelector("#volume-space-results").hidden &&
    document.querySelector("#volume-space-results").childElementCount === 0 &&
    document.querySelector("#volume-space-message").textContent === "Checking volume space…"`), "a retired reply restored prior volume results");
  await evaluate("window.releaseVolumeRead(true)");
  await until("fresh storage review did not replace the pending state", () => evaluate(
    'document.querySelector("#volume-space-message").textContent === "Storage needs review before capacity can be shown."'));
  assert(await evaluate('document.querySelector("#volume-space-results").childElementCount === 0'));
  await evaluate("window.fetch = window.fixtureOriginalFetch; delete window.fixtureOriginalFetch;");

  await visit("shares");
  await until("initial folder read did not settle", () => evaluate("!serviceState.busy && runtimeStatusState.controller === null"));
  // Selecting a folder from the authenticated inventory enters the existing
  // review workflow without sending an edit or changing the saved baseline.
  await evaluate(`(() => {
    const fetchBefore = window.fetch;
    window.folderRequests = [];
    window.folderMode = "normal";
    window.fetch = (input, options) => {
      if (input === "/api/v1/nas-services/account-review") {
        const account = (id, name, state) => ({ id, name, desired_state: state,
          native_status: "confirmed", samba_status: state, samba_revision: "4" });
        return Promise.resolve(Response.json({ schema_version: 1, scope: "stored-account-journals",
          registry_revision: "9", accounts: [account("reader", "reader", "enabled"),
            account("writer-id", "writer", "enabled"), account("old-id", "retired", "disabled")] }));
      }
      if (input !== "/api/v1/file-services/configuration") return fetchBefore(input, options);
      window.folderRequests.push(options.method);
      if (window.folderMode === "unavailable") return Promise.resolve(Response.json({}, { status: 503 }));
      return Promise.resolve(Response.json({
        schema_version: 1, scope: "development-stored-file-service-policy-only", initialized: true,
        applied: false, runtime_validated: false, activation_available: false,
        configuration: {
          format: "phantowd-file-service-config", schema_version: 1, revision: 4,
          shares: { format: "phantowd-share-config", schema_version: 1, revision: 4,
            volumes: [{ id: "archive", filesystem_uuid: "11111111-2222-3333-4444-555555555555" }],
            users: [{ id: window.folderMode === "mismatch" ? "obsolete" : "reader", name: "reader" }],
            shares: [{ id: "photos", name: "Family photos", volume_id: "archive", relative_path: "photos",
              grants: [{ user_id: window.folderMode === "mismatch" ? "obsolete" : "reader", access: "ro" }] }] },
          nfs: { format: "phantowd-nfs-policy", schema_version: 1, revision: 4, volume_revision: 4, exports: [] },
        },
      }));
    };
    window.restoreFolderFetch = () => { window.fetch = fetchBefore; };
    document.querySelector("#service-load").focus();
  })()`);
  await pressEnter();
  await until("authenticated folder inventory did not render", () => evaluate(
    'document.querySelector("#share-inventory strong")?.textContent === "Family photos"'));
  await evaluate('document.querySelector("#share-inventory button").focus()');
  await pressEnter();
  assert(await evaluate(`document.querySelector("#share-editor").open &&
    document.querySelector("#share-planner").open && document.querySelector("#service-target").value === "smb:photos" &&
    document.querySelector("#policy-path").value === "photos" && document.activeElement.id === "service-action" &&
    document.querySelector("#policy-volume").selectedOptions[0].textContent === "archive" &&
    document.querySelector("#policy-volume-manual").hidden`));
  await evaluate('document.querySelector("#share-add").focus()');
  await pressEnter();
  assert(await evaluate(`document.activeElement.id === "policy-volume" &&
    document.querySelector("#service-target").value === "" && document.querySelector("#policy-path").value === ""`));
  await evaluate(`(() => {
    const volume = document.querySelector("#policy-volume");
    volume.value = "11111111-2222-3333-4444-555555555555";
    volume.dispatchEvent(new Event("change", { bubbles: true }));
  })()`);
  assert(await evaluate(`document.querySelector("#policy-volume-manual").hidden &&
    document.querySelector("#policy-uuid").value === "11111111-2222-3333-4444-555555555555"`));
  await until("enabled users were not suggested", () => evaluate('document.querySelector("#policy-user-options").options.length === 2'));
  assert.deepEqual(await evaluate('Array.from(document.querySelector("#policy-user-options").options, option => option.value)'),
    ["reader", "writer"]);
  assert.deepEqual(await evaluate("window.folderRequests"), ["GET"]);
  await visit("users");
  assert.equal(await evaluate("navigator.onLine"), false, "the offline hint disappeared during navigation");
  const permissions = 'Array.from(document.querySelectorAll(".account-folders"), cell => cell.textContent)';
  await until("saved folder grants missing", () => evaluate(`${permissions}[0]?.includes("Family photos")`));
  assert.deepEqual(await evaluate(permissions), ["Family photosRead only", "None assigned", "None assigned"]);
  for (const [mode, expected] of [["mismatch", "Account mismatch"], ["unavailable", "Unavailable"], ["normal", "Family photos"]]) {
    await evaluate(`window.folderMode = "${mode}"; document.querySelector("${mode === "normal" ? "#refresh" : "#account-review-load"}").focus()`);
    await pressEnter();
    await until(`folder read did not show ${mode}`, () => evaluate(`${permissions}[0]?.startsWith("${expected}")`));
    assert.equal(await evaluate('document.querySelector("#account-review-rows th").textContent'), "reader");
  }
  assert.deepEqual(await evaluate("window.folderRequests"), Array(5).fill("GET"));
  await evaluate("window.restoreFolderFetch(); delete window.restoreFolderFetch; delete window.folderMode;");
  await connectionHint(false);
  await until("browser did not restore its connectivity hint", () => evaluate("navigator.onLine"));
  console.log("Chromium received live NAS samples and loaded folder grants while reporting offline");
  console.log("Chromium verified enabled user suggestions, saved folder assignments, identity mismatch, unavailable policy and refresh");

  // The host HTTPS fixture lacks the privileged RC0 supervisor. Supply only
  // that endpoint's bounded response to exercise the actual browser download.
  await visit("shares");
  await until("initial service status check did not settle", () => evaluate("runtimeStatusState.controller === null"));
  await evaluate(`(() => {
    window.fixtureOriginalFetch = window.fetch;
    window.supervisorReads = 0;
    window.fetch = (input, ...options) => {
      if (input !== "/api/v1/nas-services/runtime-status") return window.fixtureOriginalFetch(input, ...options);
      window.supervisorReads++;
      return new Promise(resolve => {
        window.releaseSupervisorStatus = () => resolve(Response.json({ schema_version: 1, scope: "supervisor-lifecycle",
          services: { smb: "review_required", nfs: "inactive", iscsi: "inactive" },
          review_reasons: { smb: "cooling_unverified" }, update_trial: "fallback_confirmation_historical",
          state_media: "no_available_blocks", cooling_gate: "admission_lost" }));
      });
    };
    document.querySelector("#runtime-status-load").focus();
  })()`);
  await pressEnter();
  await until("the supervisor status request was not sent", () => evaluate('typeof window.releaseSupervisorStatus === "function"'));
  assert.equal(await evaluate("document.activeElement.id"), "runtime-status-load");
  await evaluate(`(() => {
    const button = document.querySelector("#runtime-status-load");
    button.blur();
    button.focus();
  })()`);
  assert.equal(await evaluate("document.activeElement.id"), "runtime-status-load", "the pending supervisor button lost its focusability");
  assert.equal(await evaluate('document.activeElement.getAttribute("aria-disabled")'), "true");
  await pressEnter();
  assert.equal(await evaluate("window.supervisorReads"), 1, "a pending supervisor status request was duplicated");
  await evaluate("window.releaseSupervisorStatus();");
  await until("firmware review status did not render", () => evaluate(`Array.from(document.querySelectorAll("#runtime-status-services li")).some(
    row => row.textContent === "Firmware update: Review required (fallback was confirmed on a previous boot)")`));
  assert(await evaluate(`Array.from(document.querySelectorAll("#runtime-status-services li")).some(
    row => row.textContent === "Management state: No space outside the filesystem reserve")`));
  assert(await evaluate(`Array.from(document.querySelectorAll("#runtime-status-services li")).some(
    row => row.textContent === "Cooling: Verification lost. Data service admission remains blocked for this boot even if readings return.")`));
  assert.equal(await evaluate("document.activeElement.id"), "runtime-status-load");
  assert.equal(await evaluate('document.activeElement.getAttribute("aria-disabled")'), null);
  await evaluate("window.fetch = window.fixtureOriginalFetch; delete window.fixtureOriginalFetch;");

  // The host fixture supplies the trial responses while using the real HTTPS session.
  await visit("settings");
  assert.ok(await evaluate(`["panel-sessions", "nas-download-panel", "nas-restore-panel", "network-settings"]
    .every(id => document.getElementById(id).getClientRects().length > 0) &&
    document.querySelector("#settings-demo").hidden && document.querySelector("#backup-demo").hidden &&
    !document.querySelector("#nas-download-panel").contains(document.querySelector("#nas-restore-file"))`),
    "authenticated settings must separate exporting a backup from restoring it");
  await send("Emulation.setDeviceMetricsOverride", { width: 320, height: 740, deviceScaleFactor: 1, mobile: false });
  assert.ok(await evaluate(`(() => {
    const controls = ["nas-backup", "nas-restore-file", "nas-restore-preview", "nas-restore-save"]
      .map(id => document.getElementById(id).getBoundingClientRect());
    return document.documentElement.scrollWidth === document.documentElement.clientWidth &&
      controls.every(({ left, right, height }, index) => left >= 0 && right <= innerWidth && height >= 36 &&
        (index === 0 || controls[index - 1].bottom < controls[index].top));
  })()`), "backup and restore controls must fit and stay separated at 320px");
  await send("Emulation.clearDeviceMetricsOverride");
  await evaluate(`(() => {
    window.fixtureOriginalFetch = window.fetch;
    window.trialReads = 0;
    window.trialPosts = 0;
    window.trialNeedsReview = false;
    window.trialRecorded = false;
    const offer = { slot: "lan-1", previous: "192.0.2.10/24", candidate: "192.0.2.11/24",
      candidate_sha256: "a".repeat(64), window_seconds: 60, phase: "candidate-observed" };
    window.fetch = (input, ...options) => {
      if (input === "/api/v1/network/trial") {
        window.trialReads++;
        return Promise.resolve(window.trialNeedsReview ?
          Response.json({ error: "network_trial_reconciliation_required" }, { status: 503 }) :
          Response.json({ ...offer, phase: window.trialRecorded ? "confirmed" : offer.phase }));
      }
      if (input === "/api/v1/network/trial/confirmation") {
        window.trialPosts++;
        return new Promise(resolve => {
          window.releaseTrialConfirmation = (confirmed = false) => {
            window.trialRecorded = confirmed;
            resolve(confirmed ? Response.json({ confirmed: true }) :
              Response.json({ error: "network_trial_reconciliation_required" }, { status: 503 }));
          };
        });
      }
      return window.fixtureOriginalFetch(input, ...options);
    };
    document.querySelector("#network-settings").open = true;
    document.querySelector("#network-trial-panel summary").focus();
  })()`);
  await pressEnter();
  await pressTab();
  assert.equal(await evaluate("document.activeElement.id"), "network-trial-load");
  await pressEnter();
  await until("the candidate trial was not displayed", () => evaluate('!document.querySelector("#network-trial-confirm").hidden'));
  assert.equal(await evaluate("document.activeElement.id"), "network-trial-load");
  await pressTab();
  assert.equal(await evaluate("document.activeElement.id"), "network-trial-confirm");
  await pressEnter();
  await until("the browser did not submit the reviewed trial", () => evaluate('typeof window.releaseTrialConfirmation === "function"'));
  assert.equal(await evaluate("document.activeElement.id"), "network-trial-load");
  assert.equal(await evaluate('document.activeElement.getAttribute("aria-disabled")'), "true");
  await pressEnter();
  assert.equal(await evaluate("window.trialReads"), 1, "a pending confirmation allowed another trial request");
  await evaluate("window.releaseTrialConfirmation();");
  await until("the trial reconciliation instructions were not displayed", () => evaluate(`
    document.querySelector("#network-trial-message").textContent.includes("Reconnect using the original address") &&
    document.querySelector("#network-trial-addresses").textContent.includes("192.0.2.10/24")`));
  assert.equal(await evaluate("document.activeElement.id"), "network-trial-load");
  assert.equal(await evaluate('document.activeElement.getAttribute("aria-disabled")'), null);
  await evaluate("window.trialNeedsReview = true;");
  await pressEnter();
  await until("refresh did not clear the stale address trial", () => evaluate(`
    document.querySelector("#network-trial-message").textContent.includes("The network trial needs review") &&
    document.querySelector("#network-trial-addresses").hidden &&
    document.querySelector("#network-trial-start").hidden &&
    document.querySelector("#network-trial-confirm").hidden`));
  assert.equal(await evaluate("document.activeElement.id"), "network-trial-load");
  await evaluate("window.trialNeedsReview = false; delete window.releaseTrialConfirmation;");
  await pressEnter();
  await until("the next reviewed offer did not render", () => evaluate('!document.querySelector("#network-trial-confirm").hidden'));
  await pressTab();
  await pressEnter();
  await until("the second confirmation was not sent", () => evaluate("window.trialPosts === 2"));
  await until("a stalled confirmation did not release its keyboard control at the request deadline", () => evaluate(`
    document.activeElement.id === "network-trial-load" &&
    document.activeElement.getAttribute("aria-busy") === null &&
    document.querySelector("#network-trial-message").textContent.includes("Trial outcome unavailable")`));
  assert.equal(await evaluate("window.trialReads"), 3);
  await evaluate("window.releaseTrialConfirmation(true);");
  await evaluate(`new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))`);
  assert.match(await evaluate('document.querySelector("#network-trial-message").textContent'), /Trial outcome unavailable/);
  await pressEnter();
  await until("an explicit read did not show the recorded address confirmation", () => evaluate(`
    document.querySelector("#network-trial-message").textContent.includes("Confirmation is recorded")`));
  assert.equal(await evaluate("window.trialReads"), 4);
  assert.equal(await evaluate("window.trialPosts"), 2);
  await evaluate("window.fetch = window.fixtureOriginalFetch; delete window.fixtureOriginalFetch;");

  // The host daemon supplies HTTPS and the actual administrator session. Only
  // the retained NAS owner is simulated here, including its lost PUT reply.
  const capacity = "9223372036854774272", differentCapacity = "9223372036854773760";
  assert.equal(Number(capacity), Number(differentCapacity));
  function restoreWire(revision, bytes) {
    const schema_version = 1;
    const policyRevision = { schema_version, revision };
    return JSON.stringify({ format: "phantowd-nas-service-config", ...policyRevision,
      file_services: { format: "phantowd-file-service-config", ...policyRevision,
        shares: { format: "phantowd-share-config", ...policyRevision, volumes: [
          { id: "media", filesystem_uuid: "11111111-2222-3333-4444-555555555555" },
        ], users: [], shares: [] },
        nfs: { format: "phantowd-nfs-policy", ...policyRevision, volume_revision: revision, exports: [] } },
      iscsi: { format: "phantowd-iscsi-policy", ...policyRevision, volume_revision: revision,
        backings: [{ id: "lun", volume_id: "media", relative_path: "blocks/lun.img", capacity_bytes: 512,
          block_size: 512, allocation: "preallocated" }], targets: [] },
    }).replace('"capacity_bytes":512', `"capacity_bytes":${bytes}`);
  }
  const restoreBackup = '{"format":"phantowd-nas-policy-backup","schema_version":1,"configuration":' + restoreWire(4, capacity) + '}';
  const backupPath = join(scratch, "nas-backup.json");
  writeFileSync(backupPath, restoreBackup, { mode: 0o600 });
  await evaluate(`(() => {
    const savedScope = "stored-desired-nas-policy-only";
    const flags = { schema_version: 1, saved: false, applied: false, activation_available: false };
    const originals = [${JSON.stringify(restoreWire(4, "512"))}, ${JSON.stringify(restoreWire(5, capacity))}];
    const candidates = [${JSON.stringify(restoreWire(5, capacity))}, ${JSON.stringify(restoreWire(6, capacity))}];
    const originalFetch = window.fetch;
    const trace = window.fixtureRestore = { reads: 0, previews: [], writes: [], committed: false, mismatch: true };
    window.fixtureOriginalFetch = originalFetch;
    window.fetch = (input, options) => {
      const current = Number(trace.committed);
      if (input === "/api/v1/nas-services/configuration") {
        if (options.method === "GET") {
          trace.reads++;
          if (trace.recovery) return Promise.resolve(Response.json({ error: "nas_configuration_reconciliation_required" }, { status: 503 }));
          const wire = JSON.stringify({ ...flags, scope: savedScope, revision: 4 + current,
            configuration: null, backing_capacities: { lun: current ? ${JSON.stringify(capacity)} : "512" } });
          return Promise.resolve(new Response(wire.replace('"configuration":null', '"configuration":' + originals[current]),
            { headers: { "Content-Type": "application/json" } }));
        }
        trace.writes.push({ body: options.body, csrf: Boolean(options.headers["X-PhantoWD-CSRF"]) });
        trace.committed = true;
        trace.saveSignal = options.signal;
        const reply = Response.json({ ...flags, scope: savedScope, revision: 5, saved: true });
        return new Promise(resolve => { trace.finishSaveReply = () => resolve(reply); });
      }
      if (input === "/api/v1/nas-services/restore-preview") {
        trace.previews.push({ body: options.body, expected: options.headers["X-PhantoWD-Expected-Revision"] });
        const reply = Response.json({ ...flags, scope: "nas-policy-restore-preview-only", runtime_validated: false,
          expected_revision: 4 + current, candidate_json: candidates[current], matches_current: trace.committed,
          backing_capacities: { lun: trace.mismatch ? ${JSON.stringify(differentCapacity)} : ${JSON.stringify(capacity)} } });
        if (trace.committed) return Promise.resolve(reply);
        return new Promise(resolve => { trace.finishReview = () => resolve(reply); });
      }
      return originalFetch(input, options);
    };
  })()`);
  const { root } = await send("DOM.getDocument");
  const { nodeId: upload } = await send("DOM.querySelector", { nodeId: root.nodeId, selector: "#nas-restore-file" });
  await send("DOM.setFileInputFiles", { nodeId: upload, files: [backupPath] });
  assert.match(await evaluate('document.querySelector("#nas-restore-status").textContent'), /Backup selected/);
  await evaluate('document.querySelector("#nas-restore-file").focus();');
  await pressTab();
  assert.equal(await evaluate("document.activeElement.id"), "nas-restore-preview");
  await pressEnter();
  await until("the NAS backup review request was not sent", () => evaluate('typeof fixtureRestore.finishReview === "function"'));
  assert.equal(await evaluate("document.activeElement.id"), "nas-restore-preview", "pending review lost keyboard focus");
  assert.equal(await evaluate('document.activeElement.getAttribute("aria-disabled")'), "true");
  await pressEnter();
  assert.equal(await evaluate("fixtureRestore.previews.length"), 1);
  await evaluate("fixtureRestore.finishReview();");
  await until("a mismatch between the exact candidate capacity and the display value did not block review", () => evaluate(`
    document.querySelector("#nas-restore-review").hidden && document.querySelector("#nas-restore-save").disabled &&
    document.querySelector("#nas-restore-status").textContent.includes("Complete NAS review is unavailable")`));
  assert.equal(await evaluate("fixtureRestore.writes.length"), 0);
  await evaluate("fixtureRestore.mismatch = false; delete fixtureRestore.finishReview;");
  await pressEnter();
  await until("the explicit retry of the backup review was not sent", () => evaluate('typeof fixtureRestore.finishReview === "function"'));
  await evaluate("fixtureRestore.finishReview();");
  await until("the NAS review did not show the exact 64-bit capacity", () => evaluate(
    `!document.querySelector("#nas-restore-review").hidden && document.querySelector("#nas-restore-diff").textContent.includes(${JSON.stringify(capacity)})`));
  assert.equal(await evaluate("fixtureRestore.writes.length"), 0);
  await pressTab();
  assert.equal(await evaluate("document.activeElement.id"), "nas-restore-review", "the review must precede Save in keyboard order");
  await pressTab();
  assert.equal(await evaluate("document.activeElement.id"), "nas-restore-save");
  await pressEnter();
  await until("no explicit reviewed PUT was sent", () => evaluate('typeof fixtureRestore.finishSaveReply === "function"'));
  assert.equal(await evaluate("document.activeElement.id"), "nas-restore-status", "saving lost its status focus");
  await pressEnter();
  assert.deepEqual(await evaluate("fixtureRestore.writes"), [{ body: restoreWire(5, capacity), csrf: true }]);
  await until("the stalled reply did not offer reconciliation after the deadline", () => evaluate(
    'document.querySelector("#nas-restore-status").textContent.includes("may have committed") && !document.querySelector("#nas-restore-preview").disabled'));
  assert.equal(await evaluate("fixtureRestore.saveSignal.aborted"), true);
  await evaluate("fixtureRestore.finishSaveReply();");
  assert.match(await evaluate('document.querySelector("#nas-restore-status").textContent'), /may have committed/,
    "a late reply cannot confirm a timed-out save");
  assert.equal(await evaluate("document.activeElement.id"), "nas-restore-preview", "the next recovery action did not receive focus");
  await evaluate("fixtureRestore.recovery = true;");
  await pressEnter();
  await until("the NAS recovery response did not explain console recovery", () => evaluate(
    'document.querySelector("#nas-restore-status").textContent.includes("root console") && document.querySelector("#nas-restore-save").disabled'));
  assert.equal(await evaluate("fixtureRestore.previews.length"), 2);
  assert.equal(await evaluate("fixtureRestore.writes.length"), 1);
  assert.equal(await evaluate("document.activeElement.id"), "nas-restore-preview");
  await evaluate("fixtureRestore.recovery = false;");
  await pressEnter();
  await until("reconciliation did not compare the retained result", () => evaluate(
    'document.querySelector("#nas-restore-status").textContent.includes("definitions match the attempted backup")'));
  assert.equal(await evaluate("document.activeElement.id"), "nas-restore-file", "reconciliation did not return focus to the file field");
  assert.deepEqual(await evaluate("fixtureRestore.previews"), [
    { body: restoreBackup, expected: "4" }, { body: restoreBackup, expected: "4" }, { body: restoreBackup, expected: "5" },
  ]);
  assert.equal(await evaluate("fixtureRestore.reads"), 4);
  assert.equal(await evaluate("fixtureRestore.writes.length"), 1);
  await evaluate("window.fetch = window.fixtureOriginalFetch; delete window.fixtureOriginalFetch;");

  const networkCounts = { interfaces: 2, addresses: 3, routes: 4, unresolved_routes: 1,
    rules: 2, unresolved_rules: 0, next_hop_objects: 0, unresolved_next_hop_objects: 0 };
  await visit("technical");
  await evaluate(`(() => {
    const originalFetch = window.fetch;
    window.networkObservationReads = 0;
    window.fetch = (input, ...options) => {
      if (input !== "/api/v1/network/observation") return originalFetch(input, ...options);
      window.networkObservationReads++;
      return Promise.resolve(Response.json({ schema_version: 1, scope: "local-kernel-network",
        counts: ${JSON.stringify(networkCounts)} }));
    };
    document.querySelector("#network-observation-panel").open = true;
    document.querySelector("#network-observe").focus();
  })()`);
  assert.equal(await evaluate("window.networkObservationReads"), 0);
  await pressEnter();
  await until("network counts did not appear after the manual check", () => evaluate(
    '!document.querySelector("#network-observation-counts").hidden && document.querySelector("#network-observation-counts").textContent.includes("Addresses: 3")'));

  const priorReport = await evaluate("JSON.parse(supportSnapshot.serialize(Date.now()))");
  const apiRequests = `performance.getEntriesByType("resource").filter(entry =>
    new URL(entry.name).pathname.startsWith("/api/v1/")).length`;
  const beforeExport = await evaluate(apiRequests);
  await evaluate('document.querySelector("#support-panel summary").focus();');
  await pressEnter();
  assert(await evaluate('document.querySelector("#support-panel").open'));
  const supportTree = await send("Accessibility.getFullAXTree");
  assert(supportTree.nodes.some(node => node.role.value === "button" && node.name?.value === "Download sanitized report"),
    "support download is missing from the accessibility tree");
  await pressTab();
  assert.equal(await evaluate("document.activeElement.id"), "support-download");
  await pressEnter();
  const downloaded = await readSupportDownload();
  assert.equal(downloaded.received_at, priorReport.received_at);
  assert.equal(downloaded.observations.data_volume_space, undefined, "a retired volume check appeared in the download");
  const { update_trial, service_runtime, state_media, cooling_gate, network, ...snapshotObservations } = downloaded.observations;
  assert.equal(await evaluate("window.networkObservationReads"), 1, "export used another network request");
  assert(Number.isFinite(Date.parse(network.received_at)));
  assert.deepEqual(network, { counts: networkCounts, received_at: network.received_at });
  assert.deepEqual(snapshotObservations, priorReport.observations);
  assert.equal(snapshotObservations.system.tls_certificate_status, "valid");
  assert(["kernel-synchronized", "kernel-unsynchronized", "leap-adjustment", "unavailable"].includes(
    snapshotObservations.system.clock_synchronization));
  assert(!Object.hasOwn(snapshotObservations.system, "tls_certificate"));
  assert(!JSON.stringify(snapshotObservations.system).includes(executableSHA256));
  assert(!JSON.stringify(snapshotObservations.system).includes(expiry(certificate).replace(" ", "T")));
  assert.deepEqual(Object.keys(update_trial), ["status", "received_at"]);
  assert.equal(update_trial.status, "fallback_confirmation_historical");
  assert(Number.isFinite(Date.parse(update_trial.received_at)));
  assert.deepEqual(state_media, { status: "no_available_blocks", received_at: update_trial.received_at });
  assert.deepEqual(cooling_gate, { status: "admission_lost", received_at: update_trial.received_at });
  assert.deepEqual(service_runtime, {
    services: { smb: "review_required", nfs: "inactive", iscsi: "inactive" },
    review_reasons: { smb: "cooling_unverified" }, received_at: update_trial.received_at,
  });
  assert.equal(await evaluate(apiRequests), beforeExport, "export triggered a new API request");
  assert.equal(await evaluate("document.activeElement.id"), "support-download", "export lost keyboard focus");

  await visit("shares");
  await until("initial service status check did not settle", () => evaluate("runtimeStatusState.controller === null"));
  await evaluate(`(() => {
    window.fixtureOriginalFetch = window.fetch;
    window.fetch = (input, ...options) => {
      if (input === "/api/v1/nas-services/runtime-status") {
        return Promise.resolve(Response.json({ error: "authentication_required" }, { status: 401 }));
      }
      const response = window.fixtureOriginalFetch(input, ...options);
      if (input !== "/api/v1/auth/status") return response;
      return new Promise(resolve => { window.releaseSupervisorSessionCheck = () => resolve(response); });
    };
    document.querySelector("#runtime-status-load").focus();
  })()`);
  await pressEnter();
  await until("the supervisor refusal did not trigger a session check", () => evaluate(
    'typeof window.releaseSupervisorSessionCheck === "function"'));
  assert(await evaluate(`document.querySelector("#dashboard-content").hidden &&
    !${snapshot}.hasAttribute("datetime") && supportSnapshot === null && runtimeStatusState.observation === null`),
  "a supervisor refusal left prior diagnostics or a support report available");
  assert.equal(await evaluate("document.activeElement.id"), "auth-title");
  await evaluate("window.releaseSupervisorSessionCheck();");
  await until("the rechecked session did not load a fresh snapshot", currentSnapshot);
  assert.equal(await evaluate("document.activeElement.id"), "page-title");
  assert(await evaluate('document.querySelector("#network-observation-counts").hidden && networkObservation === null'));
  await evaluate("window.fetch = window.fixtureOriginalFetch; delete window.fixtureOriginalFetch;");

  await visit("technical");
  await evaluate(`(() => {
    window.fixtureOriginalFetch = window.fetch;
    let heldSnapshotSystem = false;
    let refusedStorage = false;
    let checks = 0;
    window.fetch = async (input, ...options) => {
      if (input === "/api/v1/system" && !heldSnapshotSystem) {
        heldSnapshotSystem = true;
        const response = window.fixtureOriginalFetch(input, { ...options[0], signal: undefined });
        window.refusedSnapshotSystemSignal = options[0].signal;
        await new Promise(resolve => { window.releaseRefusedSnapshotSystem = resolve; });
        window.refusedSnapshotSystemReturned = true;
        return response;
      }
      if (input === "/api/v1/storage" && !refusedStorage) {
        refusedStorage = true;
        return Response.json({ error: "authentication_required" }, { status: 401 });
      }
      const response = window.fixtureOriginalFetch(input, ...options);
      if (input !== "/api/v1/auth/status" || ++checks !== 1) return response;
      return new Promise(resolve => { window.releaseRefusedSnapshotAuth = () => resolve(response); });
    };
    document.querySelector("#refresh").focus();
  })()`);
  await pressEnter();
  await until("the first refused snapshot domain did not retire the dashboard while system was pending", () => evaluate(
    'typeof window.releaseRefusedSnapshotAuth === "function" && typeof window.releaseRefusedSnapshotSystem === "function"'));
  assert(await evaluate(`document.querySelector("#dashboard-content").hidden &&
    !${snapshot}.hasAttribute("datetime") && supportSnapshot === null && window.refusedSnapshotSystemSignal.aborted`));
  assert.equal(await evaluate("document.activeElement.id"), "auth-title");
  await evaluate("window.releaseRefusedSnapshotAuth();");
  const freshAfterRefusal = await until("session recheck did not load a fresh snapshot", currentSnapshot);
  await evaluate("window.releaseRefusedSnapshotSystem();");
  await until("the retired system response was not returned", () => evaluate("window.refusedSnapshotSystemReturned"));
  assert.equal(await currentSnapshot(), freshAfterRefusal, "the retired system reply replaced the fresh snapshot");
  await evaluate("window.fetch = window.fixtureOriginalFetch; delete window.fixtureOriginalFetch;");

  await evaluate('document.querySelector("#refresh").focus();');
  const beforeInterruption = await evaluate(apiRequests);
  await internet(true);
  await until("a browser offline event left stale diagnostics visible", () => evaluate(
    `${status}.textContent.includes("reported a network interruption") &&
    !${snapshot}.hasAttribute("datetime") && document.querySelector("#support-download").disabled`));
  assert(await evaluate(`document.querySelector("#resource-cpu").textContent === "—" &&
    document.querySelector("#resource-memory").textContent === "—"`), "offline event left a live resource reading visible");
  assert.equal(await evaluate(apiRequests), beforeInterruption, "an offline event triggered a request");
  assert.equal(await evaluate("document.activeElement.id"), "refresh", "offline event lost keyboard focus");
  await evaluate(`(() => {
    const original = window.fetch;
    window.interruptedReads = 0;
    window.fetch = (...args) => { window.interruptedReads++; return original(...args); };
    window.restoreInterruptedFetch = () => { window.fetch = original; };
  })()`);
  await visit("users");
  await visit("overview");
  await visit("technical");
  assert.equal(await evaluate("window.interruptedReads"), 0, "offline navigation restarted automatic reads");
  await evaluate(`window.restoreInterruptedFetch(); delete window.restoreInterruptedFetch;
    delete window.interruptedReads; document.querySelector("#refresh").focus();`);
  await pressEnter();
  await until("offline refresh left stale values visible", () => evaluate(
    `${status}.textContent.includes("Current values were cleared") &&
    !${snapshot}.hasAttribute("datetime") &&
    document.querySelector("#kernel-value").textContent === "Unavailable" &&
    document.querySelector("#management-executable-value").hidden &&
    document.querySelector("#soc-temperature-value").hidden &&
    document.querySelector("#tls-certificate-value").hidden &&
    !document.querySelector("#error-banner").hidden`));
  assert.equal(await evaluate("document.activeElement.id"), "refresh", "failed refresh lost keyboard focus");
  await evaluate('document.querySelector("#support-download").focus();');
  await pressEnter();
  const unavailableReport = await readSupportDownload();
  assert.notEqual(unavailableReport.received_at, downloaded.received_at);
  assert.deepEqual(unavailableReport.observations, Object.fromEntries(
    ["system", "storage", "arrays", "mounts"].map(domain => [domain, { status: "unavailable" }])));
  await internet(false);
  await evaluate('document.querySelector("#refresh").focus();');
  await pressEnter();
  const after = await until("dashboard did not recover without another sign-in", currentSnapshot);
  assert(Date.parse(after) >= Date.parse(before), "recovered snapshot predates the first sample");
  assert.equal(await evaluate(`${status}.textContent`), availableStatus);
  assert.equal(await evaluate("document.activeElement.id"), "refresh", "successful refresh lost keyboard focus");
  assert(await evaluate('!document.querySelector("#support-download").disabled'));

  const secondTarget = await fetch(`http://127.0.0.1:${debugPort}/json/new?${encodeURIComponent(`${origin}/#technical`)}`, {
    method: "PUT", signal: AbortSignal.timeout(4000),
  });
  assert(secondTarget.ok, `could not open a second same-origin tab: ${secondTarget.status}`);
  const peer = await connectDevTools((await secondTarget.json()).webSocketDebuggerUrl);
  const peerRead = (expression) => evaluate(expression, peer);
  const peerSnapshot = () => peerRead(
    `document.querySelector("#dashboard-content")?.hidden === false && ${snapshot}.hasAttribute("datetime")`);
  await until("second tab could not observe the shared browser session", peerSnapshot);
  await peerRead(`(() => {
    const originalFetch = window.fetch;
    window.fetch = async (...args) => {
      const response = await originalFetch(...args);
      if (args[0] === "/api/v1/system" && !window.releaseSystemRead) {
        await new Promise(resolve => { window.releaseSystemRead = resolve; });
        window.heldSystemResponseReturned = true;
      }
      return response;
    };
    document.querySelector("#refresh").focus();
    document.querySelector("#refresh").click();
  })()`);
  await until("second tab did not hold an authenticated response", () => peerRead('typeof window.releaseSystemRead === "function"'));
  assert.equal(await peerRead("document.activeElement.id"), "refresh", "pending refresh lost keyboard focus");
  const pendingTree = await peer("Accessibility.getFullAXTree");
  const pendingRefresh = pendingTree.nodes.find(node => node.role.value === "button" && node.name?.value === "Refreshing…");
  assert(pendingRefresh?.properties?.some(property => property.name === "disabled" && property.value.value === true),
    "pending refresh is missing its disabled state from the accessibility tree");
  assert(await peerRead('document.querySelector("#support-download").disabled && supportSnapshot === null'),
    "an in-flight refresh left the prior support report available");
  await peerRead('document.querySelector("#logout").focus();');
  assert.equal(await peerRead("document.activeElement.id"), "logout");
  const peerRetired = () => peerRead(`document.querySelector("#dashboard-content").hidden &&
    !${snapshot}.hasAttribute("datetime") && document.querySelector("#support-download").disabled &&
    !document.querySelector("#auth-retry").hidden`);
  await evaluate('document.querySelector("#logout").focus();');
  await pressEnter();
  await until("sign-out left private data visible in the second tab", peerRetired);
  await until("keyboard sign-out lost its focus destination", () => evaluate('document.activeElement.id === "auth-title"'));
  assert.equal(await peerRead("document.activeElement.id"), "auth-title");
  await peerRead("window.releaseSystemRead();");
  await until("held response was not returned", () => peerRead("window.heldSystemResponseReturned"));
  assert(await peerRetired(), "a late authenticated response repopulated the retired tab");

  async function signIn(password) {
    await until("sign-in form did not open", () => evaluate('!document.querySelector("#auth-form").hidden'));
    await evaluate(`document.querySelector("#auth-username").value = ${JSON.stringify(credentials.username)};
      document.querySelector("#auth-password").value = ${JSON.stringify(password)};
      document.querySelector("#auth-submit").focus();`);
    await pressEnter();
    await until("sign-in did not restore current diagnostics", currentSnapshot);
  }
  await signIn(credentials.password);
  async function verifyPeerSession() {
    await peerRead('document.querySelector("#auth-retry").focus(); document.activeElement.click();');
    await until("second tab did not verify the new sign-in", peerSnapshot);
    assert.equal(await peerRead("document.activeElement.id"), "page-title", "session check lost its focus destination");
  }
  await verifyPeerSession();

  async function changePassword(current, next) {
    if (await evaluate("location.hash") !== "#settings") await visit("settings");
    await evaluate(`document.querySelector("#password-panel").open = true;
      document.querySelector("#password-current").value = ${JSON.stringify(current)};
      document.querySelector("#password-new").value = ${JSON.stringify(next)};
      document.querySelector("#password-confirm").value = ${JSON.stringify(next)};
      document.querySelector("#password-submit").focus();`);
    await pressEnter();
  }
  const nextPassword = randomBytes(24).toString("base64url");
  await evaluate(`(() => {
    window.fixtureOriginalFetch = window.fetch;
    window.passwordPosts = 0;
    window.fetch = (...args) => {
      if (args[0] === "/api/v1/auth/session") throw new TypeError("fixture interrupted the session check");
      if (args[0] === "/api/v1/auth/password") window.passwordPosts++;
      return window.fixtureOriginalFetch(...args);
    };
  })()`);
  await changePassword(credentials.password, nextPassword);
  await until("failed session check did not explain where the change stopped", () => evaluate(
    'document.querySelector("#auth-error").textContent.includes("Session check failed before password submission")'));
  assert.equal(await evaluate("window.passwordPosts"), 0);
  assert(await peerSnapshot(), "a change that was never submitted retired the other tab's session");
  await evaluate(`window.fetch = window.fixtureOriginalFetch;
    document.querySelector("#auth-retry").click();`);
  await until("session check did not restore the preserved session", currentSnapshot);
  await evaluate(`(() => {
    let confirmed = false;
    window.fetch = async (...args) => {
      if (confirmed && args[0] === "/api/v1/auth/status") throw new TypeError("fixture interrupted the status check");
      const response = await window.fixtureOriginalFetch(...args);
      if (args[0] === "/api/v1/auth/password") {
        window.passwordPosts++;
        confirmed = response.ok;
      }
      return response;
    };
  })()`);
  await changePassword(credentials.password, nextPassword);
  await until("password change left private data visible in the second tab", peerRetired);
  await until("a follow-up status failure hid the confirmed password change", () => evaluate(
    'document.querySelector("#auth-error").textContent.startsWith("Password changed.")'));
  await until("password change lost its focus destination", () => evaluate('document.activeElement.id === "auth-title"'));
  assert.equal(await evaluate("window.passwordPosts"), 1);
  await evaluate(`window.fetch = window.fixtureOriginalFetch; delete window.fixtureOriginalFetch;
    document.querySelector("#auth-retry").click();`);
  await signIn(nextPassword);

  await peerRead(`(() => {
    const originalFetch = window.fetch;
    window.fetch = async (...args) => {
      const response = await originalFetch(...args);
      if (args[0] === "/api/v1/auth/status" && !window.releaseAuthRead) {
        await new Promise(resolve => { window.releaseAuthRead = resolve; });
        window.heldAuthResponseReturned = true;
      }
      return response;
    };
    document.querySelector("#auth-retry").click();
  })()`);
  await until("second tab did not hold its authenticated status response", () => peerRead('typeof window.releaseAuthRead === "function"'));
  await evaluate('document.querySelector("#logout-all").click();');
  await until("sign out all did not end the primary session", () => evaluate('!document.querySelector("#auth-form").hidden'));
  await peerRead("window.releaseAuthRead();");
  await until("held status response was not processed", () => peerRead(
    'window.heldAuthResponseReturned && !document.querySelector("#auth-retry").hasAttribute("aria-disabled")'));
  assert(await peerRetired(), "a late authenticated status reopened the retired tab");

  // Hold a real signed-out HTTP response from the primary tab across the next login.
  await evaluate(`(() => {
    window.fixtureOriginalFetch = window.fetch;
    let hold = true;
    window.fetch = async (...args) => {
      const capture = hold && args[0] === "/api/v1/auth/status";
      if (capture) hold = false;
      const response = await window.fixtureOriginalFetch(...args);
      if (capture) await new Promise(resolve => { window.releasePrimaryAuth = resolve; });
      return response;
    };
    updateAuthView({ refresh: false }).then(() => { window.primaryAuthProcessed = true; });
  })()`);
  await until("the primary tab did not hold its signed-out status response", () => evaluate('typeof window.releasePrimaryAuth === "function"'));
  await signIn(nextPassword);
  await evaluate("window.releasePrimaryAuth();");
  await until("the primary tab did not process its earlier status response", () => evaluate("window.primaryAuthProcessed"));
  assert(await currentSnapshot(), "an earlier signed-out response cleared the new authenticated snapshot");
  await evaluate("window.fetch = window.fixtureOriginalFetch; delete window.fixtureOriginalFetch;");
  await verifyPeerSession();

  await evaluate(`(() => {
    const originalFetch = window.fetch;
    window.passwordPosts = 0;
    window.fetch = async (...args) => {
      if (args[0] !== "/api/v1/auth/password") return originalFetch(...args);
      window.passwordPosts++;
      const response = await originalFetch(...args);
      window.passwordWriteAccepted = response.ok;
      throw new TypeError("fixture withheld the password-change response");
    };
  })()`);
  const recoveredPassword = randomBytes(24).toString("base64url");
  await changePassword(nextPassword, recoveredPassword);
  await until("uncertain password change left data visible in the other tab", peerRetired);
  await until("primary tab did not report the uncertain outcome", () => evaluate(
    'document.querySelector("#auth-error").textContent.includes("outcome could not be confirmed")'));
  assert.equal(await evaluate("document.activeElement.id"), "auth-title", "uncertain password change lost its focus destination");
  assert(await evaluate("window.passwordWriteAccepted"));
  await evaluate('document.querySelector("#auth-retry").click();');
  await signIn(recoveredPassword);
  assert.equal(await evaluate("window.passwordPosts"), 1, "the uncertain change was automatically retried");

  process.kill(-server.pid, "SIGTERM");
  await until("management did not exit before certificate replacement", () =>
    server.exitCode !== null || server.signalCode !== null);
  await startManagement(replacementCert, replacementKey, replacement);
  const restartedPage = await send("Page.navigate", { url: origin });
  assert(!restartedPage.errorText, restartedPage.errorText);
  await until("the old session did not retire after management restarted", () => evaluate(
    `document.querySelector("#auth-form")?.dataset.mode === "login" && document.querySelector("#dashboard-content").hidden`));
  assert(await evaluate("window.isSecureContext"));
  const restartedStatus = await send("Runtime.evaluate", { awaitPromise: true, returnByValue: true, expression: `(async () => {
    const response = await fetch("/api/v1/auth/status", { cache: "no-store" });
    const status = await response.json();
    return { ok: response.ok, authenticated: status.authenticated, setupRequired: status.setup_required };
  })()` });
  assert(!restartedStatus.exceptionDetails, restartedStatus.exceptionDetails?.exception?.description);
  assert.deepEqual(restartedStatus.result.value, { ok: true, authenticated: false, setupRequired: false });
  await signIn(recoveredPassword);
  assert.equal(await evaluate('document.querySelector("#tls-certificate-value").textContent'),
    `HTTPS certificate expires ${expiry(replacement)} UTC`, "the dashboard did not show the replacement certificate expiration");
  console.log("Chromium trusted the replacement key under the same issuer, retired the old session and signed in with the retained account");
  console.log("dashboard Chromium HTTPS sign-in, live CPU and memory, keyboard navigation, supervisor session recovery, accessible volume space, IPv4 trial reconciliation, NAS restore reconciliation, support download, 390/768/1280px layout, offline recovery and cross-tab session retirement passed");
} finally {
  for (const socket of sockets) socket.close();
  for (const { child } of children.reverse()) {
    if (child.pid) {
      try { process.kill(-child.pid, "SIGTERM"); }
      catch (error) { if (error.code !== "ESRCH") throw error; }
    }
  }
  await Promise.race([Promise.all(children.map(({ done }) => done)), pause(2000, undefined, { ref: false })]);
  for (const { child } of children) {
    if (child.pid && child.exitCode === null && child.signalCode === null) process.kill(-child.pid, "SIGKILL");
  }
  await Promise.all(children.map(({ done }) => done));
  rmSync(scratch, { recursive: true, force: true });
}
