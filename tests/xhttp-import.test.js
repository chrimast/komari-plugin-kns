"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const Module = require("node:module");

function response() {
  return { headers: {}, statusCode: 200, body: "", setHeader(name, value) { this.headers[name.toLowerCase()] = value; }, end(value) { this.body = value == null ? "" : String(value); } };
}

const ENC = "mlkem768x25519plus.native.0rtt.AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-abc";
const UUID = "faaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";

test("an existing Xray VLESS XHTTP Reality node can be scanned, imported and claimed", async () => {
  const storage = fs.mkdtempSync(path.join(os.tmpdir(), "kns-xhttp-import-"));
  const originalLoad = Module._load;
  const routes = new Map();
  const crons = [];
  let plugin;
  const machineUuid = "123e4567-e89b-42d3-a456-426614174000";
  let taskResult = null;
  let execParams = null;
  const mockServer = {
    route(method, url, handler) { routes.set(method + " " + url, handler); },
    cron(expression, handler) { crons.push({ expression, handler }); },
    async call(method, params) {
      if (method === "admin:listClients") return [{ uuid: machineUuid, name: "test-node", ipv4: "1.2.3.4", os: "linux", arch: "amd64" }];
      if (method === "common:getNodesLatestStatus") return { [machineUuid]: { online: true } };
      if (method === "admin:exec") { execParams = params; return { task_id: "task-" + Math.random().toString(16).slice(2) }; }
      if (method === "admin:getSpecificTaskResult") return taskResult;
      throw new Error("unexpected RPC " + method);
    },
  };
  Module._load = function (request, parent, isMain) {
    if (request === "server") return mockServer;
    return originalLoad.call(this, request, parent, isMain);
  };
  global.__storageDir__ = storage;
  const target = require.resolve("../kns/index");
  delete require.cache[target];
  const headers = { host: "monitor.example", origin: "https://monitor.example", "content-type": "application/json" };
  const tick = async () => { await crons.find((item) => item.expression === "@every 15s").handler(); await new Promise((resolve) => setTimeout(resolve, 20)); };
  try {
    plugin = require(target);
    plugin.load();
    await new Promise((resolve) => setTimeout(resolve, 10));
    const admin = { context: { principal: { roles: ["admin"], username: "tester" } }, headers: { host: "monitor.example" } };
    const post = async (body) => { const res = response(); await routes.get("POST /api/kns/admin/action")({ ...admin, headers, body: JSON.stringify(body) }, res); return res; };
    const state = async () => { const res = response(); await routes.get("GET /api/kns/admin/state")({ ...admin, query: {} }, res); return JSON.parse(res.body); };

    const setup = await post({ action: "setup.complete", publicBaseUrl: "https://monitor.example", defaultNode: { protocol: "vless", listenPort: 443, listenAddress: "::" }, autoProvisionNewProbes: false });
    assert.equal(setup.statusCode, 200, setup.body);

    const xrayNode = (override = {}) => ({ tag: "legacy-xhttp", protocol: "vless-xhttp", listen: { port: 8443, address: "::", transport: "tcp" }, managed: false, importable: true, options: { security: "reality", sni: "www.example.com" }, reason: "", ...override });
    const discovery = (nodes) => ({ schema: 1, adapterVersion: "1.9.0", runtime: { engine: "sing-box", id: "onebox-main" }, instances: [], runtimes: [{ runtime: { engine: "sing-box", id: "onebox-main" }, instances: [] }, { runtime: { engine: "xray", id: "onebox-xray" }, instances: nodes }] });
    const runtimeStatus = { schema: 1, adapterVersion: "1.9.0", runtime: { engine: "sing-box", id: "onebox-main", oneboxScriptVersion: "1.0.15", oneboxScriptSha256: "a".repeat(64), singBoxVersion: "unknown", serviceState: "inactive" } };
    const marker = "\nKNS_RUNTIME_STATUS=" + JSON.stringify(runtimeStatus);

    // Scan: only the well-formed unmanaged xhttp node is importable; the others carry their reason.
    taskResult = { exit_code: 0, stdout: "KNS_DISCOVERY=" + JSON.stringify(discovery([
      xrayNode(),
      xrayNode({ tag: "multi", listen: { port: 8444, address: "::", transport: "tcp" }, importable: false, reason: "multiple_users" }),
      xrayNode({ tag: "claimed", listen: { port: 8445, address: "::", transport: "tcp" }, managed: true, importable: true, reason: "already_managed" }),
      xrayNode({ tag: "plain", protocol: "vless", listen: { port: 8446, address: "::", transport: "tcp" }, importable: true, reason: "" }),
    ])) + marker };
    const scan = await post({ action: "machine.discover", machineUuid, idempotencyKey: "scan-xhttp-1" });
    assert.ok([200, 202].includes(scan.statusCode), scan.body);
    await tick();
    const scanned = (await state()).machines[0].discoveredNodes;
    const byTag = Object.fromEntries(scanned.map((node) => [node.tag, node]));
    assert.equal(byTag["legacy-xhttp"].importable, true);
    assert.equal(byTag["legacy-xhttp"].runtimeId, "onebox-xray");
    assert.equal(byTag.multi.importable, false);
    assert.equal(byTag.multi.reason, "multiple_users");
    assert.equal(byTag.claimed.importable, false, "a node that is already managed is never importable");
    assert.equal(byTag.plain.importable, false, "non-xhttp nodes of the Xray runtime stay unsupported");

    // Import request goes to the Xray runtime and carries the legacy tag.
    const importBody = { action: "machine.import", machineUuid, legacyTag: "legacy-xhttp", tags: ["prod"], endpointHost: "2.3.4.5", confirm: true, idempotencyKey: "import-xhttp-1" };
    const started = await post(importBody);
    assert.equal(started.statusCode, 202, started.body);
    const notImportable = await post({ ...importBody, legacyTag: "multi", idempotencyKey: "import-multi-1" });
    assert.equal(notImportable.statusCode, 409);
    assert.equal(JSON.parse(notImportable.body).error.code, "legacy_node_not_importable");
    const request = JSON.parse(Buffer.from(execParams.command.match(/printf %s '([A-Za-z0-9+/=]+)' \| base64 -d/)[1], "base64").toString("utf8"));
    assert.equal(request.action, "claim");
    assert.deepEqual(request.runtime, { engine: "xray", id: "onebox-xray" });
    assert.equal(request.instance.protocol, "vless-xhttp");
    assert.equal(request.instance.legacyTag, "legacy-xhttp");
    assert.equal(request.instance.listenPort, 8443);

    const tag = "kns-" + request.instance.id;
    const report = (override = {}) => ({
      schema: 1, jobId: request.jobId, machineUuid, status: "succeeded", runtime: { id: "onebox-xray", engine: "xray" },
      instances: [{
        id: request.instance.id, legacyTag: "legacy-xhttp", tag, protocol: "vless-xhttp", listen: { port: 8443, transport: "tcp" },
        tls: { security: "reality", sni: "www.example.com", publicKey: "public-key-value", shortId: "01ab" },
        credential: { type: "uuid", value: UUID, flow: "xtls-rprx-vision" },
        transport: { type: "xhttp", path: "/legacy", mode: "stream-one", xPaddingBytes: "50-500" },
        encryption: ENC,
        resources: [{ type: "oneboxInbound", id: tag, owned: true, shared: false }],
        ...override,
      }],
      artifactVersion: "1.9.0",
    });
    const send = async (body) => { const res = response(); await routes.get("POST /api/kns/report")({ headers: { authorization: "Bearer " + request.report.oneTimeToken, "content-type": "application/json" }, body: JSON.stringify(body) }, res); return res; };
    // A claim that does not own its inbound, or answers for the wrong runtime, is refused.
    assert.equal((await send(report({ resources: [{ type: "configFragment", id: tag, owned: false, shared: true }] }))).statusCode, 400);
    const wrongEngine = report(); wrongEngine.runtime = { id: "onebox-main", engine: "sing-box" };
    assert.equal((await send(wrongEngine)).statusCode, 400);
    const accepted = await send(report());
    assert.equal(accepted.statusCode, 204, accepted.body);

    // Verification: the legacy tag is gone and the kns tag is managed.
    taskResult = { exit_code: 0, stdout: "KNS_DISCOVERY=" + JSON.stringify(discovery([xrayNode({ tag, managed: true, importable: false })])) + marker };
    await tick();
    const after = await state();
    const job = after.jobs.find((item) => item.id === request.jobId);
    assert.equal(job.state, "succeeded", job.message);
    const instance = after.instances.find((item) => item.legacyTag === "legacy-xhttp");
    assert.ok(instance, "claimed instance is registered");
    assert.equal(instance.protocol, "vless-xhttp");
    assert.equal(instance.runtimeId, "onebox-xray");
    assert.equal(instance.managedBy, "onebox");
    assert.equal(instance.oneboxTag, tag);
    assert.deepEqual(instance.transport, { type: "xhttp", path: "/legacy", mode: "stream-one", xPaddingBytes: "50-500" });
    // The recovered options let a later reconfigure start from the node's real settings.
    assert.equal(instance.options.flow, "xtls-rprx-vision");
    assert.equal(instance.options.xhttpMode, "stream-one");
    assert.equal(instance.options.xhttpPath, "/legacy");
    assert.equal(instance.options.paddingBytes, "50-500");
    assert.equal(instance.options.encryption, "native");
    assert.equal(instance.options.encryptionAuth, "x25519");
    const serialized = JSON.stringify(after);
    assert.ok(!serialized.includes(UUID) && !serialized.includes(ENC), "credentials are not exposed to the admin UI");
    assert.equal(after.runtimes.find((item) => item.id === "onebox-xray").references, 1);
    const reconfigure = await post({ action: "reconfigure", machineUuid, instanceId: instance.id, protocol: instance.protocol, listenPort: 8443, options: instance.options, confirm: true, idempotencyKey: "legacy-reconfigure" });
    assert.equal(reconfigure.statusCode, 202, reconfigure.body);
    assert.deepEqual(JSON.parse(Buffer.from(execParams.command.match(/printf %s '([A-Za-z0-9+/=]+)'/)[1], "base64")).runtime, request.runtime);
  } finally {
    if (plugin) plugin.unload();
    Module._load = originalLoad;
    delete global.__storageDir__;
    fs.rmSync(storage, { recursive: true, force: true });
    delete require.cache[target];
  }
});
