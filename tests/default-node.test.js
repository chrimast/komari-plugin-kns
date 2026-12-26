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

async function withPlugin(fn) {
  const storage = fs.mkdtempSync(path.join(os.tmpdir(), "kns-default-node-"));
  const originalLoad = Module._load;
  const routes = new Map();
  const crons = [];
  const baseUuid = "123e4567-e89b-42d3-a456-426614174000";
  const newUuid = "223e4567-e89b-42d3-a456-426614174000";
  const ctx = { clients: [{ uuid: baseUuid, name: "old-node", ipv4: "1.2.3.4", os: "linux", arch: "amd64" }], execParams: null };
  const mockServer = {
    route(method, url, handler) { routes.set(method + " " + url, handler); },
    cron(expression, handler) { crons.push({ expression, handler }); },
    async call(method, params) {
      if (method === "admin:listClients") return ctx.clients;
      if (method === "common:getNodesLatestStatus") return Object.fromEntries(ctx.clients.map((client) => [client.uuid, { online: true }]));
      if (method === "admin:exec") { ctx.execParams = params; return { task_id: "task-1" }; }
      if (method === "admin:getSpecificTaskResult") return null;
      throw new Error("unexpected RPC " + method);
    },
  };
  Module._load = function (request, parent, isMain) {
    if (request === "server") return mockServer;
    return originalLoad.call(this, request, parent, isMain);
  };
  global.__storageDir__ = storage;
  const originalFetch = global.fetch;
  global.fetch = async () => { throw new Error("offline in tests"); };
  const target = require.resolve("../kns/index");
  delete require.cache[target];
  let plugin;
  try {
    plugin = require(target);
    plugin.load();
    await new Promise((resolve) => setTimeout(resolve, 10));
    const admin = { context: { principal: { roles: ["admin"], username: "tester" } }, headers: { host: "monitor.example" } };
    const headers = { host: "monitor.example", origin: "https://monitor.example", "content-type": "application/json" };
    const post = async (body) => { const res = response(); await routes.get("POST /api/kns/admin/action")({ ...admin, headers, body: JSON.stringify(body) }, res); return res; };
    const state = async () => { const res = response(); await routes.get("GET /api/kns/admin/state")({ ...admin, query: {} }, res); return JSON.parse(res.body); };
    const tick = async () => { await crons.find((item) => item.expression === "@every 15s").handler(); await new Promise((resolve) => setTimeout(resolve, 30)); };
    await fn({ post, state, tick, ctx, newUuid, baseUuid });
  } finally {
    if (plugin) plugin.unload();
    Module._load = originalLoad;
    global.fetch = originalFetch;
    delete global.__storageDir__;
    fs.rmSync(storage, { recursive: true, force: true });
    delete require.cache[target];
  }
}

const decodeRequest = (command) => JSON.parse(Buffer.from(command.match(/printf %s '([A-Za-z0-9+/=]+)' \| base64 -d/)[1], "base64").toString("utf8"));

test("the default template validates engine, protocol and per-protocol options", async () => {
  await withPlugin(async ({ post, state }) => {
    const setup = { action: "setup.complete", publicBaseUrl: "https://monitor.example", autoProvisionNewProbes: false };
    const bad = [
      [{ protocol: "trojan", listenPort: 443 }, "invalid_default_protocol"],
      [{ protocol: "vless", engine: "xray", listenPort: 443 }, "invalid_default_engine"],
      [{ protocol: "vless-xhttp", engine: "xray", listenPort: 443 }, "invalid_default_engine"],
      [{ protocol: "vless", listenPort: 443, options: { xhttpMode: "auto" } }, "invalid_default_options"],
      [{ protocol: "vless", listenPort: 443, options: "x" }, "invalid_default_options"],
      [{ protocol: "vless-xhttp", listenPort: 443, options: { xhttpMode: "bogus" } }, "invalid_xhttp_mode"],
      [{ protocol: "vless-xhttp", listenPort: 443, options: { encryption: "none", encryptionAuth: "mlkem768" } }, "invalid_encryption_auth"],
      [{ protocol: "vless-xhttp", listenPort: 443, options: { paddingBytes: "900-100" } }, "invalid_padding_bytes"],
      [{ protocol: "hysteria2", listenPort: 443, options: { sni: "not a host" } }, "invalid_sni"],
      [{ protocol: "anytls", listenPort: 443, options: { sni: "not a host" } }, "invalid_sni"],
      [{ protocol: "hysteria2", listenPort: 443, options: { sni: "www.example.com", obfs: "salamander" } }, "invalid_default_options"],
    ];
    for (const [defaultNode, code] of bad) {
      const res = await post({ ...setup, defaultNode });
      assert.equal(res.statusCode, 400, JSON.stringify(defaultNode) + " " + res.body);
      assert.equal(JSON.parse(res.body).error.code, code, JSON.stringify(defaultNode));
    }
    assert.equal((await state()).settings.setupComplete, false, "rejected templates must not finish setup");

    const ok = await post({ ...setup, defaultNode: { engine: "sing-box", protocol: "vless-xhttp", listenPort: 8443, listenAddress: "0.0.0.0", options: { flow: "xtls-rprx-vision", xhttpMode: "stream-one", xhttpPath: "/t", paddingBytes: "50-500", encryption: "xorpub", encryptionAuth: "mlkem768" } } });
    assert.equal(ok.statusCode, 200, ok.body);
    const saved = (await state()).settings.defaultNode;
    assert.equal(saved.engine, "sing-box");
    assert.equal(saved.protocol, "vless-xhttp");
    assert.deepEqual(saved.options, { flow: "xtls-rprx-vision", xhttpMode: "stream-one", xhttpPath: "/t", paddingBytes: "50-500", encryption: "xorpub", encryptionAuth: "mlkem768" });
  });
});

test("switching the protocol drops the previous protocol's options and bumps the template version", async () => {
  await withPlugin(async ({ post, state }) => {
    const first = await post({ action: "setup.complete", publicBaseUrl: "https://monitor.example", autoProvisionNewProbes: false, defaultNode: { protocol: "vless-xhttp", listenPort: 443, options: { xhttpMode: "packet-up", encryption: "native" } } });
    assert.equal(first.statusCode, 200, first.body);
    const before = (await state()).settings.defaultNode;
    // Same protocol, no options in the request: the saved options are kept.
    assert.equal((await post({ action: "settings.defaults.update", defaultNode: { listenPort: 443 } })).statusCode, 200);
    const kept = (await state()).settings.defaultNode;
    assert.deepEqual(kept.options, before.options);
    assert.equal(kept.version, before.version, "an unchanged template keeps its version");
    // Changing only an option is a new template version.
    assert.equal((await post({ action: "settings.defaults.update", defaultNode: { options: { xhttpMode: "stream-up", encryption: "native" } } })).statusCode, 200);
    const changed = (await state()).settings.defaultNode;
    assert.equal(changed.version, before.version + 1);
    // Switching protocol does not carry xhttp options over.
    assert.equal((await post({ action: "settings.defaults.update", defaultNode: { protocol: "hysteria2", options: { sni: "www.example.com" } } })).statusCode, 200);
    const hy2 = (await state()).settings.defaultNode;
    assert.equal(hy2.protocol, "hysteria2");
    assert.equal(hy2.engine, "sing-box");
    assert.deepEqual(hy2.options, { sni: "www.example.com" });
    assert.equal(hy2.version, changed.version + 1);
    const back = await post({ action: "settings.defaults.update", defaultNode: { protocol: "vless" } });
    assert.equal(back.statusCode, 200, back.body);
    assert.deepEqual((await state()).settings.defaultNode.options, {}, "options of another protocol are never inherited");
  });
});

test("a legacy template without engine or options still means VLESS + Reality on sing-box", async () => {
  await withPlugin(async ({ post, state }) => {
    const res = await post({ action: "setup.complete", publicBaseUrl: "https://monitor.example", autoProvisionNewProbes: false, defaultNode: { protocol: "vless", listenPort: 443, listenAddress: "::" } });
    assert.equal(res.statusCode, 200, res.body);
    const node = (await state()).settings.defaultNode;
    assert.equal(node.protocol, "vless");
    assert.equal(node.engine, "sing-box");
    assert.deepEqual(node.options, {});
  });
});

for (const scenario of [
  { name: "VLESS XHTTP Reality on MiChongs sing-box", node: { engine: "sing-box", protocol: "vless-xhttp", listenPort: 8443, options: { xhttpMode: "stream-one", xhttpPath: "/a", paddingBytes: "10-20", encryption: "native", encryptionAuth: "x25519" } }, runtime: { engine: "sing-box", id: "onebox-main" }, options: { security: "reality", xhttpMode: "stream-one", xhttpPath: "/a", paddingBytes: "10-20", encryption: "native", encryptionAuth: "x25519", sni: "" }, transport: "tcp" },
  { name: "VLESS Reality without vision", node: { protocol: "vless", listenPort: 443, options: { flow: "" } }, runtime: { engine: "sing-box", id: "onebox-main" }, options: { security: "reality", flow: "", sni: "" }, transport: "tcp" },
  { name: "Hysteria2 on sing-box", node: { protocol: "hysteria2", listenPort: 8444, options: { sni: "www.example.com" } }, runtime: { engine: "sing-box", id: "onebox-main" }, options: { sni: "www.example.com" }, transport: "udp" },
  { name: "AnyTLS on sing-box", node: { protocol: "anytls", listenPort: 8445, options: { sni: "www.example.com" } }, runtime: { engine: "sing-box", id: "onebox-main" }, options: { sni: "www.example.com" }, transport: "tcp" },
]) {
  test("a new probe is auto-deployed with the chosen template: " + scenario.name, async () => {
    await withPlugin(async ({ post, state, tick, ctx, newUuid }) => {
      const setup = await post({ action: "setup.complete", publicBaseUrl: "https://monitor.example", defaultNode: scenario.node, autoProvisionNewProbes: true, confirmAutoProvision: true });
      assert.equal(setup.statusCode, 200, setup.body);
      ctx.clients = ctx.clients.concat([{ uuid: newUuid, name: "new-node", ipv4: "5.6.7.8", os: "linux", arch: "amd64" }]);
      assert.equal((await post({ action: "machine.sync" })).statusCode, 200);
      ctx.execParams = null;
      for (let i = 0; i < 4 && !ctx.execParams; i += 1) await tick();
      assert.ok(ctx.execParams, "an install job must be dispatched to the new probe");
      assert.deepEqual(ctx.execParams.clients, [newUuid], "only the new probe is touched");
      const request = decodeRequest(ctx.execParams.command);
      assert.equal(request.action, "install");
      assert.deepEqual(request.runtime, scenario.runtime);
      assert.equal(request.instance.protocol, scenario.node.protocol);
      assert.equal(request.instance.listenPort, scenario.node.listenPort);
      assert.equal(request.instance.transport, scenario.transport);
      assert.deepEqual(request.instance.options, scenario.options);
    });
  });
}

test("an unchanged-looking auto deployment does not touch probes that existed before setup", async () => {
  await withPlugin(async ({ post, tick, ctx }) => {
    const setup = await post({ action: "setup.complete", publicBaseUrl: "https://monitor.example", defaultNode: { protocol: "vless-xhttp", listenPort: 8443, options: {} }, autoProvisionNewProbes: true, confirmAutoProvision: true });
    assert.equal(setup.statusCode, 200, setup.body);
    ctx.execParams = null;
    await tick(); await tick();
    assert.equal(ctx.execParams, null, "baseline probes are never installed automatically");
  });
});

test("an empty template port means a random high port per probe that avoids ports already in use", async () => {
  await withPlugin(async ({ post, state, tick, ctx, newUuid }) => {
    const setup = await post({ action: "setup.complete", publicBaseUrl: "https://monitor.example", defaultNode: { protocol: "vless", options: {} }, autoProvisionNewProbes: true, confirmAutoProvision: true });
    assert.equal(setup.statusCode, 200, setup.body);
    assert.equal((await state()).settings.defaultNode.listenPort, 0, "no port in the template stays random");
    const ports = [];
    for (let i = 0; i < 3; i += 1) {
      const uuid = "32" + i + "e4567-e89b-42d3-a456-426614174000";
      ctx.clients = ctx.clients.concat([{ uuid, name: "n" + i, ipv4: "5.6.7." + (8 + i), os: "linux", arch: "amd64" }]);
      assert.equal((await post({ action: "machine.sync" })).statusCode, 200);
      ctx.execParams = null;
      for (let j = 0; j < 4 && !ctx.execParams; j += 1) await tick();
      assert.ok(ctx.execParams, "install dispatched for probe " + i);
      assert.deepEqual(ctx.execParams.clients, [uuid]);
      const port = decodeRequest(ctx.execParams.command).instance.listenPort;
      assert.ok(Number.isInteger(port) && port >= 20000 && port <= 59999, "random high port, got " + port);
      ports.push(port);
      ctx.execParams = null;
      // free the single in-flight job slot of this probe so the next one is not blocked
      for (let j = 0; j < 2; j += 1) await tick();
    }
    assert.ok(new Set(ports).size >= 2, "ports differ between probes: " + ports.join(","));
  });
});

test("an explicit template port is still used as-is, and 0 or blank is accepted", async () => {
  await withPlugin(async ({ post, state }) => {
    const setup = { action: "setup.complete", publicBaseUrl: "https://monitor.example", autoProvisionNewProbes: false };
    assert.equal((await post({ ...setup, defaultNode: { protocol: "vless", listenPort: 8443 } })).statusCode, 200);
    assert.equal((await state()).settings.defaultNode.listenPort, 8443);
    // A missing port keeps the saved one; 0 and "" mean random.
    assert.equal((await post({ action: "settings.defaults.update", defaultNode: {} })).statusCode, 200);
    assert.equal((await state()).settings.defaultNode.listenPort, 8443);
    for (const value of ["", 0]) {
      assert.equal((await post({ action: "settings.defaults.update", defaultNode: { listenPort: 9443 } })).statusCode, 200);
      assert.equal((await state()).settings.defaultNode.listenPort, 9443);
      const res = await post({ action: "settings.defaults.update", defaultNode: { listenPort: value } });
      assert.equal(res.statusCode, 200, JSON.stringify(value) + res.body);
      assert.equal((await state()).settings.defaultNode.listenPort, 0, JSON.stringify(value) + " means random");
    }
    const bad = await post({ action: "settings.defaults.update", defaultNode: { listenPort: 70000 } });
    assert.equal(bad.statusCode, 400);
  });
});
