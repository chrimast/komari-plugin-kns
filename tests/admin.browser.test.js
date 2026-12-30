"use strict";

// Optional real-browser acceptance: KNS_PLAYWRIGHT_MODULE=/absolute/path/to/playwright node --test tests/admin.browser.test.js
// Serves the real plugin page, but all API responses and tokens are isolated test fixtures.
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const http = require("node:http");

const driver = process.env.KNS_PLAYWRIGHT_MODULE;
test("machine-centered admin browser acceptance with isolated API fixtures", { skip: !driver }, async (t) => {
  const { chromium } = require(driver);
  const root = path.resolve(__dirname, "../pages");
  const server = http.createServer((req, res) => {
    const file = ({ "/": "admin.html", "/admin.html": "admin.html", "/qrcode-generator.js": "qrcode-generator.js", "/qrcode-generator-utf8.js": "qrcode-generator-utf8.js" })[req.url];
    if (!file) { res.writeHead(404); res.end(); return; }
    res.setHeader("Content-Type", file.endsWith(".js") ? "text/javascript" : "text/html;charset=utf-8");
    res.end(fs.readFileSync(path.join(root, file)));
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const browser = await chromium.launch({ channel: "chrome", headless: true });
  t.after(() => browser.close());
  const context = await browser.newContext({ permissions: ["clipboard-read", "clipboard-write"] });
  const page = await context.newPage();
  page.setDefaultTimeout(5000);
  const errors = [];
  page.on("pageerror", (error) => errors.push(error.message));
  const machine = { uuid: "machine-a", name: "Test machine", online: true, ipv4: "8.8.8.8", ipv6: "2606:4700:4700::1111", policy: { deployAllowed: true, addressMode: "dual" } };
  const state = { revision: 1, settings: { setupComplete: true, maxBatch: 10, defaultNode: { listenPort: 443 } }, machines: [machine, { ...machine, uuid: "offline", name: "Offline machine", online: false }],
    instances: [{ id: "node-a", machineUuid: machine.uuid, name: "Existing node", protocol: "vless", listen: { port: 443, transport: "tcp", address: "::" }, endpoint: { host: "8.8.8.8", port: 443 }, publish: true, enabled: true, health: { state: "healthy", level: "L1-TCP" }, remoteStatus: { installed: true, enabled: true, serviceState: "active", checkedAt: new Date().toISOString() } }],
    jobs: [], profiles: [{ id: "profile-a", name: "默认订阅", formats: ["uri", "mihomo-full"], tokens: [{ id: "existing-token" }] }], audit: [], backups: [] };
  const sent = [];
  await page.route("**/api/kns/**", async (route) => {
    if (route.request().method() === "GET") { await route.fulfill({ json: state }); return; }
    const body = route.request().postDataJSON(); sent.push(body);
    if (body.action === "profile.token.show") {
      const subscriptionUrls = { uri: "https://fixture.invalid/sub?token=synthetic-uri", "mihomo-full": "https://fixture.invalid/sub?token=synthetic-mihomo" };
      await route.fulfill({ status: 201, json: { subscriptionUrls, availableSubscriptionUrls: { ...subscriptionUrls, loon: "https://fixture.invalid/sub?format=loon&token=synthetic-loon", surge: "https://fixture.invalid/sub?format=surge&token=synthetic-quanx" } } }); return;
    }
    if (body.action === "machine.install.check") {
      const job = { id: "job-" + sent.length, machineUuid: body.machineUuid, action: body.action, state: "succeeded", message: "fixture check passed" };
      state.jobs.unshift(job);
      await route.fulfill({ status: 202, json: { ok: true, job } }); return;
    }
    const job = { id: "job-" + sent.length, machineUuid: machine.uuid, instanceId: body.instanceId || "new-node", action: body.action, protocol: body.protocol, state: "dispatched", message: "fixture dispatch", batchId: body.batchId };
    state.jobs.unshift(job);
    await route.fulfill({ status: 202, json: body.action === "install.batch" ? { results: [{ machineUuid: machine.uuid, accepted: true, job }] } : { job } });
  });
  await page.goto(`http://127.0.0.1:${server.address().port}/`);
  await page.locator('[data-panel="machines"]').click();
  await page.getByRole("heading", { name: "Test machine", exact: true }).waitFor();
  const node = page.locator('[data-instance-id="node-a"]');
  assert.match(await node.textContent(), /运行：运行正常/);
  assert.match(await node.textContent(), /网络：TCP 可达（非代理握手）/);
  assert.match(await node.textContent(), /订阅：允许发布/);
  assert.equal(await page.locator('[data-machine-uuid="offline"]').getByRole("button", { name: "安装节点", exact: true }).isDisabled(), true);

  // Expansion survives real-page refresh; no switching into separate instance/task pages.
  await page.locator('[data-machine-uuid="machine-a"] .machine-nodes > summary').click();
  await page.locator('[data-panel="overview"]').click();
  await page.locator("#refresh").click();
  await page.waitForFunction(() => document.getElementById("globalStatus").textContent.includes("刷新成功"));
  await page.locator('[data-panel="machines"]').click();
  assert.equal(await page.locator('[data-machine-uuid="machine-a"] .machine-nodes').evaluate((node) => node.open), true);

  // Three steps, auto allocation and multi-protocol selection.
  await page.locator('[data-machine-uuid="machine-a"]').getByRole("button", { name: "安装节点", exact: true }).click();
  assert.equal(await page.locator("#installWizard").isVisible(), true);
  assert.equal(await page.locator('[data-machine-select][value="machine-a"]').isChecked(), true);
  await page.waitForFunction(() => document.getElementById("installSelectionSummary").textContent.includes("已核查 1 台"));
  await page.locator("#deployNext").click();
  assert.equal(await page.locator('#protocolOptions [data-protocol-port]').count(), 0);
  const add = async (type, transport) => {
    await page.selectOption('#protocolType', type);
    if (transport) await page.selectOption('#protocolTransport', transport);
    await page.click('#addProtocol');
  };
  assert.equal(await page.inputValue('#protocolType'), '');
  await page.setViewportSize({ width: 375, height: 812 });
  await page.click('#deployNext');
  assert.ok(await page.isVisible('#deployStep2'));
  await add('anytls');
  await page.fill('[data-protocol-port="anytls"]', '7443');
  await page.click('[data-protocol-id="anytls"] .advanced-fields summary');
  await page.check('[data-protocol-allow-insecure="anytls"]');
  await page.selectOption('[data-protocol-security="anytls"]', 'reality');
  assert.equal(await page.isVisible('[data-protocol-allow-insecure="anytls"]'), false);
  await page.fill('[data-protocol-sni="anytls"]', 'demo.example');
  await add('tuic');
  await add('vless', 'xhttp');
  await page.click('[data-protocol-id="vless-xhttp"] .advanced-fields summary');
  await page.selectOption('[data-protocol-encryption="vless-xhttp"]', 'none');
  assert.equal(await page.isVisible('[data-protocol-encryption-auth]'), false);
  await add('hysteria2');
  assert.equal(await page.locator('[data-protocol-hop]').count(), 1);
  assert.equal(await page.inputValue('[data-protocol-hop]'), 'off');
  assert.equal(await page.isVisible('[data-protocol-hop-ports]'), false);
  await page.selectOption('[data-protocol-hop]', 'on');
  assert.equal(await page.inputValue('[data-protocol-hop-interval]'), '30');
  await page.fill('[data-protocol-hop-ports]', '443-443');
  await page.click('#deployNext');
  await page.locator('#installStatus').filter({hasText:/跳跃/}).waitFor();
  await page.fill('[data-protocol-hop-ports]', '20000-30000');
  await page.fill('[data-protocol-hop-interval]', '45');
  assert.ok(await page.locator('#deployStep2').evaluate(e => e.scrollWidth <= e.clientWidth + 1));
  await page.selectOption('#entryMode','nat');
  await page.fill('#endpointHost','nat.example');
  await page.click('#deployNext');
  await page.locator('#installStatus').filter({hasText:/NAT.*跳跃/}).waitFor();
  await page.selectOption('#entryMode','machine');
  await page.click('[data-protocol-id="hysteria2"] .advanced-fields summary');
  await page.selectOption('[data-protocol-obfs]', 'salamander');
  await page.fill('[data-protocol-obfs-password]', 'fixture-secret');
  await add('shadowsocks');
  await add('vless', 'tcp');
  assert.equal(await page.locator('#protocolOptions > details').count(), 6);
  assert.equal(await page.locator('#protocolOptions > details[open]').count(), 1);
  assert.ok(await page.locator('#deployStep2').evaluate(e => e.scrollWidth <= e.clientWidth + 1));
  await page.click('#deployNext');
  const review = await page.innerText('#deployReview');
  assert.match(review, /VLESS XHTTP Reality/);
  assert.match(review, /7443.*Reality.*demo.example/);
  assert.match(review, /salamander/);
  assert.match(review, /20000-30000.*45 秒/);
  assert.doesNotMatch(review, /fixture-secret|跳过证书校验/);
  await page.click('#deployBack');
  for (const width of [375, 1280]) {
    await page.setViewportSize({ width, height: 812 });
    const draft = page.locator('[data-protocol-id="vless-xhttp"]');
    const summary = draft.locator(':scope > summary');
    const remove = summary.locator('button[data-remove-protocol]');
    for (const open of [false, true]) {
      assert.equal(await draft.evaluate(e => e.open), open);
      assert.ok(await remove.isVisible(), `remove in summary at ${width}px, open=${open}`);
      assert.equal(await remove.innerText(), '×');
      assert.match(await remove.getAttribute('aria-label'), /删除.*VLESS XHTTP/);
      assert.match(await remove.getAttribute('title'), /删除/);
      assert.ok(await remove.evaluate(button => {
        const box = button.getBoundingClientRect();
        const bar = button.closest('summary').getBoundingClientRect();
        const text = document.createRange();
        text.selectNodeContents(button.closest('summary').firstChild);
        return text.getBoundingClientRect().right <= box.left && Math.abs(bar.right - box.right) <= 2 && box.right <= innerWidth;
      }));
      if (open && width === 1280) await remove.press('Space');
      else await remove.click();
      assert.equal(await draft.count(), 0);
      assert.equal(await page.locator('#protocolOptions > details').count(), 5);
      assert.equal(await page.inputValue('[data-protocol-port="anytls"]'), '7443');
      assert.equal(await page.inputValue('[data-protocol-hop-interval]'), '45');
      await add('vless', 'xhttp');
    }
    await summary.click();
  }
  for (const id of ['vless', 'shadowsocks', 'hysteria2', 'vless-xhttp', 'tuic', 'anytls']) {
    const row = page.locator(`[data-protocol-id="${id}"]`);
    if (!await row.evaluate(e => e.open)) await row.locator(':scope > summary').click();
    if (id === 'anytls') assert.equal(await row.locator('[data-protocol-port]').inputValue(), '7443');
    await row.locator('[data-remove-protocol]').click();
  }
  await add('hysteria2');
  assert.equal(await page.locator('[data-protocol-sni="hysteria2"]').evaluate((field) => field.required), false, "Hysteria2 SNI stays optional for automatic selection");
  assert.equal(await page.locator('[data-protocol-port="hysteria2"]').inputValue(), "443");
  await page.selectOption('[data-protocol-hop]', 'on');
  await page.fill('[data-protocol-hop-interval]', '45');
  await page.setViewportSize({ width: 1280, height: 800 });
  await add('vless', 'tcp');
  assert.equal(await page.locator('[data-protocol-port="vless"]').inputValue(), "444");
  await add('shadowsocks');
  assert.equal(await page.locator('[data-protocol-port="shadowsocks"]').inputValue(), "445");
  assert.equal(await page.locator('#protocolType option[value="tsubasa"]').count(), 0);
  await page.locator("#entryMode").selectOption("nat");
  await page.locator("#endpointHost").fill("shared.example");
  await page.locator('[data-protocol-external-port="vless"]').fill("30443");
  assert.match(await page.locator("#connectionPreview").textContent(), /shared\.example:30443/);
  await page.locator("#entryMode").selectOption("machine");
  assert.equal(await page.locator("#endpointHost").inputValue(), "");
  assert.equal(await page.locator('[data-protocol-external-port="vless"]').inputValue(), "");
  await page.locator("#deployNext").click();
  assert.equal(await page.locator("#deployStep3").isVisible(), true);
  await page.locator("#installBatch").click();
  await page.locator("#operationConfirm").click();
  await page.waitForFunction(() => document.getElementById("deploymentResultRows").textContent.includes("已发送到机器"));
  assert.equal(await page.locator("#installBatch").isDisabled(), true);
  const installed = sent.find(body => body.action === 'install.batch');
  assert.equal(installed.protocol,'hysteria2');
  assert.equal(installed.options.hopPorts,'20000-30000');
  assert.equal(installed.options.hopInterval,45);
  assert.equal(sent.filter((body) => body.action === "install.batch").length, 1);
  state.jobs[0].state = "needs_reconcile";
  await page.waitForFunction(() => document.getElementById("deploymentResultRows").textContent.includes("尚未提交"));
  assert.equal(sent.filter((body) => body.action === "install.batch").length, 1, "unverified first protocol stops subsequent protocols");
  assert.match(await page.locator("#deploymentResultRows").textContent(), /需要核查机器状态/);
  await page.locator("#cancelInstall").click();
  await page.locator("#operationConfirm").click();

  // Status check outcome stays on the initiating node.
  await page.locator('[data-panel="machines"]').click();
  if (!await page.locator('[data-machine-uuid="machine-a"] .machine-nodes').evaluate((item) => item.open)) await page.locator('[data-machine-uuid="machine-a"] .machine-nodes > summary').click();
  await node.getByRole("button", { name: "核查", exact: true }).click();
  await page.locator("#operationConfirm").click();
  state.jobs[0].state = "succeeded"; state.jobs[0].message = "fixture verified";
  await page.locator('[data-panel="overview"]').click();
  await page.locator("#refresh").click();
  await page.locator('[data-panel="machines"]').click();
  await page.waitForFunction(() => document.querySelector('[data-instance-id="node-a"] [data-instance-status]').textContent.includes("fixture verified"));

  // One-time selected-format links, clipboard, QR, cleanup and cancellation.
  await page.locator('[data-panel="overview"]').click();
  await page.locator("#homeSubscriptionFormat").selectOption("mihomo-full");
  await page.locator("#copyHomeSubscription").click();
  await page.locator("#deliveryDialog").waitFor({ state: "visible" });
  assert.equal(await page.evaluate(() => navigator.clipboard.readText()), "https://fixture.invalid/sub?token=synthetic-mihomo");
  assert.equal(await page.locator("#deliveryFormat").inputValue(), "mihomo-full");
  await page.locator("#deliveryFormat").selectOption("loon");
  assert.match(await page.locator('[data-delivery-format="loon"] textarea').inputValue(), /format=loon/);
  assert.equal(await page.locator('[data-delivery-format="loon"]').isVisible(), true);
  await page.locator("#deliveryFormat").selectOption("uri");
  await page.locator('[data-delivery-format="uri"]').getByRole("button", { name: "显示二维码" }).click();
  assert.equal(await page.locator(".qr-panel svg").isVisible(), true);
  await page.keyboard.press("Escape");
  await page.locator("#deliveryDialog").waitFor({ state: "hidden" });
  assert.equal(await page.locator("#deliveryLinks").textContent(), "");
  assert.equal(await page.locator("#converterDeliveryLinks").textContent(), "");
  assert.doesNotMatch(await page.evaluate(() => JSON.stringify(localStorage)), /synthetic-(uri|mihomo)/);
  const count = sent.filter((item) => item.action === "profile.token.create").length;
  await page.locator("#copyHomeSubscription").click(); await page.locator("#deliveryDialog").waitFor({ state: "visible" }); await page.keyboard.press("Escape");
  assert.equal(sent.filter((item) => item.action === "profile.token.create").length, count, "viewing a link does not create another token");

  for (const width of [360, 390, 768, 1024, 1440]) {
    await page.setViewportSize({ width, height: 800 });
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true, `no page overflow at ${width}px`);
  }
  await page.emulateMedia({ colorScheme: "dark" });
  await page.setViewportSize({ width: 360, height: 800 });
  await page.locator("#copyHomeSubscription").click();
  await page.locator("#deliveryDialog").waitFor({ state: "visible" });
  const bounds = await page.locator("#deliveryDialog").boundingBox();
  assert.ok(bounds.x >= 0 && bounds.x + bounds.width <= 360);
  await page.keyboard.press("Escape");
  await page.locator('[data-panel="machines"]').click();
  assert.equal(await page.locator("#homeMachineSearch").count(), 0);
  Object.assign(state.instances[0], {protocol:'hysteria2', listen:{port:443,transport:'udp'},
    options:{sni:'demo.example',upMbps:20,hopPorts:'20000-30000',hopInterval:45}});
  state.jobs = [];
  await page.reload();
  await page.click('[data-panel="machines"]');
  const list = page.locator('[data-machine-uuid="machine-a"] .machine-nodes');
  if (!await list.evaluate(e => e.open)) await list.locator(':scope > summary').click();
  await node.getByRole('button',{name:'连接入口 / NAT'}).click();
  await page.fill('[name=externalPort]','8443');
  await page.click('#operationConfirm');
  assert.match(await page.innerText('#operationStatus'),/跳跃/);
  await page.keyboard.press('Escape');
  await node.getByRole('button',{name:'修改配置'}).click();
  assert.equal(await page.inputValue('[name=hopPorts]'),'20000-30000');
  assert.equal(await page.inputValue('[name=hopInterval]'),'45');
  await page.fill('[name=listenPort]','20000');
  await page.click('#operationConfirm');
  assert.match(await page.innerText('#operationStatus'),/监听端口/);
  await page.selectOption('[name=hop]','off');
  assert.equal(await page.isVisible('[name=hopPorts]'), false);
  const submitted = page.waitForResponse(r => r.request().method() === 'POST' && r.request().postDataJSON().action === 'reconfigure');
  await page.click('#operationConfirm');
  await submitted;
  assert.deepEqual(sent.find(r => r.action === 'reconfigure').options,{sni:'demo.example',upMbps:20});
  assert.deepEqual(errors, []);
});

test("install drawer keeps a long machine list usable and protects its draft", { skip: !driver }, async (t) => {
  const { chromium } = require(driver);
  const root = path.resolve(__dirname, "../pages");
  const server = http.createServer((req, res) => {
    const file = ({ "/": "admin.html", "/qrcode-generator.js": "qrcode-generator.js", "/qrcode-generator-utf8.js": "qrcode-generator-utf8.js" })[req.url];
    if (!file) { res.writeHead(404); res.end(); return; }
    res.setHeader("Content-Type", file.endsWith(".js") ? "text/javascript" : "text/html;charset=utf-8"); res.end(fs.readFileSync(path.join(root, file)));
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const browser = await chromium.launch({ channel: "chrome", headless: true }); t.after(() => browser.close());
  const page = await browser.newPage({ viewport: { width: 390, height: 700 } });
  const machines = Array.from({ length: 40 }, (_, index) => ({ uuid: "machine-" + index, name: "Machine " + index, online: true, ipv4: "8.8.8.8", policy: { deployAllowed: true, addressMode: "ipv4" } }));
  const state = { revision: 1, settings: { setupComplete: true, defaultNode: { listenPort: 443 } }, machines, instances: [], jobs: [], profiles: [], audit: [], backups: [] };
  await page.route("**/api/kns/**", async (route) => {
    if (route.request().method() === "GET") return route.fulfill({ json: state });
    const body = route.request().postDataJSON();
    if (body.action === "machine.install.check") {
      const job = { id: "check-" + body.machineUuid, machineUuid: body.machineUuid, action: body.action, state: "succeeded", message: "fixture check passed" };
      state.jobs.unshift(job);
      return route.fulfill({ status: 202, json: { ok: true, job } });
    }
    return route.fulfill({ json: { ok: true } });
  });
  await page.goto(`http://127.0.0.1:${server.address().port}/`);
  await page.waitForFunction(() => document.getElementById("globalStatus").textContent.includes("刷新成功"));
  await page.locator("#startInstall").click();
  assert.equal(await page.locator("#installWizard").evaluate((dialog) => dialog.open), true);
  assert.equal(await page.locator("#overview").evaluate((panel) => panel.classList.contains("active")), true);
  const list = await page.locator("#installMachines").evaluate((element) => ({ height: element.clientHeight, scroll: element.scrollHeight }));
  assert.ok(list.height <= 360 && list.scroll > list.height, "the list scrolls within the drawer");
  assert.equal(await page.locator("#deployNext").isVisible(), true);
  await page.locator('[data-machine-select][value="machine-39"]').check();
  assert.equal(await page.locator('[data-machine-select][value="machine-39"]').isChecked(), true);
  await page.keyboard.press("Escape");
  await page.locator("#operationDialog").waitFor({ state: "visible" });
  await page.locator("#operationCancel").click();
  assert.equal(await page.locator("#installWizard").evaluate((dialog) => dialog.open), true);
  assert.equal(await page.locator('[data-machine-select][value="machine-39"]').isChecked(), true);
  await page.keyboard.press("Escape"); await page.locator("#operationConfirm").click();
  assert.equal(await page.locator("#installWizard").evaluate((dialog) => dialog.open), false);
});

test("handled alerts disappear but a new task or health incident is shown", { skip: !driver }, async (t) => {
  const { chromium } = require(driver); const root = path.resolve(__dirname, "../pages");
  const server = http.createServer((req, res) => {
    const file = ({ "/": "admin.html", "/qrcode-generator.js": "qrcode-generator.js", "/qrcode-generator-utf8.js": "qrcode-generator-utf8.js" })[req.url];
    if (!file) { res.writeHead(404); res.end(); return; }
    res.setHeader("Content-Type", file.endsWith(".js") ? "text/javascript" : "text/html;charset=utf-8"); res.end(fs.readFileSync(path.join(root, file)));
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve)); t.after(() => new Promise((resolve) => server.close(resolve)));
  const browser = await chromium.launch({ channel: "chrome", headless: true }); t.after(() => browser.close());
  const page = await browser.newPage();
  const state = { revision: 1, settings: { setupComplete: true, defaultNode: {} }, machines: [{ uuid: "m", name: "机器", online: true, policy: { deployAllowed: true } }],
    jobs: [{ id: "old-job", machineUuid: "m", action: "install", state: "failed", createdAt: "2026-11-10T00:00:00Z" }],
    instances: [{ id: "node", machineUuid: "m", name: "测试节点", protocol: "vless", enabled: true, health: { state: "unhealthy" } }], profiles: [], audit: [], backups: [] };
  await page.route("**/api/kns/**", async (route) => {
    if (route.request().method() === "GET") return route.fulfill({ json: state });
    const body = route.request().postDataJSON(); assert.equal(body.action, "attention.acknowledge");
    if (body.kind === "job") { const job = state.jobs.find((item) => item.id === body.jobId); job.attentionAcknowledgedAt = "now"; job.attentionAcknowledgedState = job.state; }
    else { const health = state.instances[0].health; health.attentionIncidentId = body.incidentId; health.attentionAcknowledgedIncidentId = body.incidentId; }
    return route.fulfill({ json: { ok: true, acknowledgedAt: "now" } });
  });
  await page.goto(`http://127.0.0.1:${server.address().port}/`);
  const todos = page.locator("#overviewTodos");
  await todos.getByText("任务编号 old-job").waitFor();
  await todos.locator(".result-item").filter({ hasText: "old-job" }).getByRole("button", { name: "我已处理" }).click();
  await todos.locator(".result-item").filter({ hasText: "测试节点" }).getByRole("button", { name: "我已处理" }).click();
  await page.locator("#refresh").click();
  await page.waitForFunction(() => document.getElementById("overviewTodosCard").hidden);
  assert.equal(state.jobs[0].state, "failed", "history remains available");
  state.jobs.push({ id: "new-job", machineUuid: "m", action: "install", state: "failed", createdAt: "2026-11-10T02:00:00Z" });
  state.instances[0].health.attentionIncidentId = "new-incident";
  await page.locator("#refresh").click();
  await todos.getByText("任务编号 new-job").waitFor();
  assert.equal(await todos.locator(".result-item").filter({ hasText: "测试节点" }).isVisible(), true);
});

test("subscription drawer creates, edits and protects unsaved changes", { skip: !driver }, async (t) => {
  const { chromium } = require(driver);
  const root = path.resolve(__dirname, "../pages");
  const server = http.createServer((req, res) => {
    const file = ({ "/": "admin.html", "/qrcode-generator.js": "qrcode-generator.js", "/qrcode-generator-utf8.js": "qrcode-generator-utf8.js" })[req.url];
    if (!file) { res.writeHead(404); res.end(); return; }
    res.setHeader("Content-Type", file.endsWith(".js") ? "text/javascript" : "text/html;charset=utf-8");
    res.end(fs.readFileSync(path.join(root, file)));
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const browser = await chromium.launch({ channel: "chrome", headless: true });
  t.after(() => browser.close());
  const page = await browser.newPage({ viewport: { width: 1200, height: 800 } });
  const errors = []; page.on("pageerror", (error) => errors.push(error.message));
  const profile = { id: "p1", name: "已有订阅", formats: ["uri"], tokens: [], machineUuids: [], excludeMachineUuids: [], protocols: [], includeTags: [] };
  const state = { revision: 1, settings: { setupComplete: true, defaultNode: {} }, machines: [], instances: [], jobs: [], profiles: [profile], audit: [], backups: [] };
  const sent = [];
  await page.route("**/api/kns/**", async (route) => {
    if (route.request().method() === "GET") return route.fulfill({ json: state });
    const body = route.request().postDataJSON(); sent.push(body);
    if (body.action === "profile.update") { Object.assign(profile, body); state.revision++; return route.fulfill({ json: { ok: true } }); }
    if (body.action === "profile.create") return route.fulfill({ json: { profile: { id: "new" }, subscriptionUrls: { uri: "https://fixture.invalid/sub?token=synthetic" } } });
    return route.fulfill({ json: { ok: true } });
  });
  await page.goto(`http://127.0.0.1:${server.address().port}/`);
  await page.locator('[data-panel="subscriptions"]').click();
  await page.locator('#openProfileDrawer').click();
  assert.equal(await page.locator('#profileDrawer').isVisible(), true);
  await page.locator('#profileName').fill('草稿');
  await page.locator('#cancelProfileDrawer').click();
  assert.equal(await page.locator('#operationDialog').isVisible(), true);
  await page.locator('#operationCancel').click();
  assert.equal(await page.locator('#profileName').inputValue(), '草稿');
  await page.locator('#cancelProfileDrawer').click();
  await page.locator('#operationConfirm').click();
  assert.equal(await page.locator('#profileDrawer').isVisible(), false);
  await page.locator('#openProfileDrawer').click();
  assert.equal(await page.locator('#profileName').inputValue(), '');
  await page.locator('#profileName').fill('新档案');
  await page.locator('#createProfile').click();
  await page.locator('#deliveryDialog').waitFor({ state: 'visible' });
  assert.equal(sent.at(-1).action, 'profile.create');
  assert.equal(sent.at(-1).name, '新档案');
  await page.locator('#closeDelivery').click();
  await page.getByRole('button', { name: '编辑订阅' }).click();
  assert.equal(await page.locator('#profileName').inputValue(), '已有订阅');
  await page.locator('#profileName').fill('修改后的订阅');
  await page.locator('.format-list input[value="surge"]').check();
  await page.locator('[data-profile-choice-filter="-protocols"] summary').click();
  await page.getByRole('checkbox', { name: 'AnyTLS', exact: true }).check();
  await page.locator('#createProfile').click();
  await page.locator('#profileDrawer').waitFor({ state: 'hidden' });
  assert.equal(sent.at(-1).action, 'profile.update');
  assert.equal(sent.at(-1).profileId, 'p1');
  assert.equal(sent.at(-1).name, '修改后的订阅');
  assert.deepEqual(sent.at(-1).formats, ['surge', 'uri']);
  assert.deepEqual(sent.at(-1).protocols, ['anytls']);
  await page.setViewportSize({ width: 360, height: 700 });
  await page.locator('#openProfileDrawer').click();
  const bounds = await page.locator('#profileDrawer').boundingBox();
  assert.ok(bounds.x >= 0 && bounds.x + bounds.width <= 360 && bounds.height <= 700);
  assert.equal(await page.locator('#createProfile').isVisible(), true);
  await page.keyboard.press('Escape');
  assert.equal(await page.locator('#profileDrawer').isVisible(), false);
  assert.deepEqual(errors, []);
});

test("plugin update checks, downloads and uses Komari chunk upload", { skip: !driver }, async (t) => {
  const { chromium } = require(driver);
  const root = path.resolve(__dirname, "../pages");
  const server = http.createServer((req, res) => {
    const file = ({ "/": "admin.html", "/qrcode-generator.js": "qrcode-generator.js", "/qrcode-generator-utf8.js": "qrcode-generator-utf8.js" })[req.url];
    if (!file) { res.writeHead(404); res.end(); return; }
    res.setHeader("Content-Type", file.endsWith(".js") ? "text/javascript" : "text/html;charset=utf-8");
    res.end(fs.readFileSync(path.join(root, file)));
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const browser = await chromium.launch({ channel: "chrome", headless: true });
  t.after(() => browser.close());
  const page = await browser.newPage();
  const errors = []; page.on("pageerror", (error) => errors.push(error.message));
  const state = { revision: 1, pluginVersion: "1.0.1", settings: { setupComplete: true, defaultNode: {} }, machines: [], instances: [], jobs: [], profiles: [], audit: [], backups: [] };
  const calls = [];
  await page.route("**/api/kns/**", async (route) => {
    const url = new URL(route.request().url());
    if (url.pathname.endsWith("/admin/update-package")) { calls.push("download:" + url.searchParams.get("version")); return route.fulfill({ body: Buffer.from([0x50, 0x4b, 3, 4]), contentType: "application/zip" }); }
    if (route.request().method() === "GET") return route.fulfill({ json: state });
    const body = route.request().postDataJSON();
    if (body.action === "plugin.update.prepare") return route.fulfill({ json: { ok: true, token: "fixture-lock" } });
    return route.fulfill({ json: { ok: true, currentVersion: "1.0.1", latestVersion: "1.0.2", updateAvailable: true } });
  });
  await page.route("**/api/admin/upload/**", async (route) => {
    const step = new URL(route.request().url()).pathname.split("/").pop(); calls.push(step);
    if (step === "init") { assert.equal(route.request().postDataJSON().purpose, "plugin"); return route.fulfill({ json: { status: "success", data: { upload_id: "fixture", chunk_size: 5 * 1024 * 1024 } } }); }
    if (step === "chunk") { assert.match(route.request().postData(), /upload_id/); return route.fulfill({ json: { status: "success", data: { received: true, chunk_index: 0 } } }); }
    if (step === "merge") { assert.equal(route.request().postDataJSON().upload_id, "fixture"); return route.fulfill({ json: { status: "success", data: { version: "1.0.2" } } }); }
    return route.fulfill({ json: { status: "success", data: {} } });
  });
  await page.goto(`http://127.0.0.1:${server.address().port}/`);
  await page.locator('[data-panel="settings"]').click();
  await page.locator('#checkPluginUpdate').click();
  await page.locator('#installPluginUpdate').waitFor({ state: 'visible' });
  assert.equal(await page.locator('#installPluginUpdate').textContent(), '安装 v1.0.2');
  await page.locator('#installPluginUpdate').click();
  await page.locator('#operationConfirm').click();
  await page.waitForResponse((response) => response.url().endsWith('/api/admin/upload/merge'));
  assert.deepEqual(calls, ['download:1.0.2', 'init', 'chunk', 'merge']);
  assert.deepEqual(errors, []);
});

test("one-click batch scan only claims freshly scanned online machines", { skip: !driver }, async (t) => {
  const { chromium } = require(driver);
  const root = path.resolve(__dirname, "../pages");
  const server = http.createServer((req, res) => {
    const file = ({ "/": "admin.html", "/qrcode-generator.js": "qrcode-generator.js", "/qrcode-generator-utf8.js": "qrcode-generator-utf8.js" })[req.url];
    if (!file) { res.writeHead(404); res.end(); return; }
    res.setHeader("Content-Type", file.endsWith(".js") ? "text/javascript" : "text/html;charset=utf-8"); res.end(fs.readFileSync(path.join(root, file)));
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const browser = await chromium.launch({ channel: "chrome", headless: true }); t.after(() => browser.close());
  const page = await browser.newPage(); const errors = []; page.on("pageerror", (error) => errors.push(error.message));
  const machine = { uuid: "online", name: "Online probe", online: true, ipv4: "8.8.8.8", policy: { deployAllowed: true, tags: [] } };
  const state = { revision: 1, settings: { setupComplete: true, defaultNode: {} }, machines: [machine, { uuid: "offline", name: "Offline probe", online: false, policy: {} }], instances: [], jobs: [], profiles: [], audit: [], backups: [] };
  const actions = [];
  await page.route("**/api/kns/**", async (route) => {
    if (route.request().method() === "GET") return route.fulfill({ json: state });
    const body = route.request().postDataJSON(); actions.push(body);
    const job = { id: "job-" + actions.length, action: body.action, state: "succeeded", machineUuid: body.machineUuid, legacyTag: body.legacyTag };
    if (body.action === "machine.discover") { machine.discoveredAt = new Date().toISOString(); machine.discoveredNodes = [{ tag: "old-node", protocol: "vless", importable: true, managed: false, listen: { port: 443, transport: "tcp" } }]; }
    if (body.action === "machine.import") state.instances.push({ id: "claimed", machineUuid: "online", name: "claimed", legacyTag: body.legacyTag, protocol: "vless", enabled: true, listen: { port: 443, transport: "tcp" }, endpoint: { host: "8.8.8.8", port: 443 } });
    state.jobs.unshift(job); state.revision++; return route.fulfill({ json: { ok: true, job } });
  });
  await page.goto(`http://127.0.0.1:${server.address().port}/`);
  await page.locator('[data-panel="machines"]').click();
  assert.equal(await page.locator('#machineVirtualizationFilter').count(), 0);
  assert.ok(await page.locator('.machine-heading + p.small.muted').count() > 0);
  assert.equal(await page.locator('.machine-card .machine-heading small.muted.small').count(), 0);
  assert.doesNotMatch(await page.locator('.machine-card').first().innerText(), /OneBox 只读扫描结果[\s\S]{0,180}\n[^\n]*\n[^\n]*\n/);
  const buttons = page.locator('.actions:has(> #scanAndClaimAll) > button');
  assert.deepEqual(await buttons.evaluateAll(items => items.map(item => item.id)),
    ['scanLegacySelected', 'scanAndClaimAll', 'reloadMachines', 'export']);
  assert.ok(await page.locator('#scanBatchStatus').isVisible());
  for (const width of [1280, 768, 390]) {
    await page.setViewportSize({width, height:800});
    const [a,b,c,d] = await buttons.evaluateAll(items => items.map(item => item.getBoundingClientRect().toJSON()));
    assert.ok(a.top === b.top && c.top === d.top && a.left === c.left && b.left === d.left && a.right < b.left && a.bottom < c.top && d.right <= width);
    const bar = await page.locator('.machine-toolbar').boundingBox();
    if (width >= 768) assert.ok(a.left >= bar.x + bar.width);
    const heads = page.locator('.machine-heading');
    assert.ok(await heads.count());
    assert.ok(await heads.evaluateAll(items => items.every(item => {
      const title = item.querySelector('h3').getBoundingClientRect();
      const meta = item.querySelector('.machine-meta').getBoundingClientRect();
      return title.right <= meta.left && Math.abs(item.getBoundingClientRect().right-meta.right)<1 && title.top < meta.bottom && meta.top < title.bottom;
    })));
  }
  await page.locator('#scanAndClaimAll').click();
  assert.match(await page.locator('#operationDescription').textContent(), /重载对应 OneBox 服务/);
  await page.locator('#operationConfirm').click();
  await page.waitForFunction(() => document.querySelector('#batchClaimStatus').textContent.includes('批量处理结束'), { timeout: 15000 });
  assert.deepEqual(actions.map((item) => [item.action, item.machineUuid]), [["machine.discover", "online"], ["machine.import", "online"]]);
  assert.equal(actions[1].legacyTag, "old-node");
  assert.match(await page.locator('#batchClaimStatus').textContent(), /已接管 1 个节点/);
  assert.deepEqual(errors, []);
});
