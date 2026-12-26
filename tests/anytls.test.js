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

test("AnyTLS accepts padding scheme and idle-session options, other protocols reject them", async () => {
  await withPlugin(async ({ post, ctx, baseUuid }) => {
    assert.equal((await post({ action: "setup.complete", publicBaseUrl: "https://monitor.example", defaultNode: { protocol: "vless", listenPort: 443 }, autoProvisionNewProbes: false })).statusCode, 200);
    const base = { action: "install", machineUuid: baseUuid, protocol: "anytls", listenPort: 18443, listenAddress: "::", confirm: true };
    const scheme = ["stop=8", "0=30-30", "1=100-400", "2=400-500,c,500-1000"];
    const bad = [
      [{ paddingScheme: ["0=30-30"] }, "invalid_padding_scheme"],
      [{ paddingScheme: ["stop=8", "stop=9"] }, "invalid_padding_scheme"],
      [{ paddingScheme: ["stop=8", "x;rm=1"] }, "invalid_padding_scheme"],
      [{ paddingScheme: "stop=8" }, "invalid_padding_scheme"],
      [{ idleSessionTimeout: "60" }, "invalid_idleSessionTimeout"],
      [{ idleSessionTimeout: 0 }, "invalid_idleSessionTimeout"],
      [{ minIdleSession: -1 }, "invalid_minIdleSession"],
      [{ minIdleSession: 101 }, "invalid_minIdleSession"],
    ];
    for (const [extra, code] of bad) {
      const res = await post({ ...base, options: { sni: "a.example.com", ...extra }, idempotencyKey: "bad-" + code + JSON.stringify(extra) });
      assert.equal(res.statusCode, 400, JSON.stringify(extra) + res.body);
      assert.equal(JSON.parse(res.body).error.code, code, JSON.stringify(extra));
    }
    for (const protocol of ["hysteria2", "tuic"]) {
      const res = await post({ ...base, protocol, options: { sni: "a.example.com", paddingScheme: scheme }, idempotencyKey: "other-" + protocol });
      assert.equal(res.statusCode, 400, protocol + res.body);
      assert.equal(JSON.parse(res.body).error.code, "invalid_options");
    }
    ctx.execParams = null;
    const ok = await post({ ...base, options: { sni: "a.example.com", paddingScheme: scheme, idleSessionCheckInterval: 20, idleSessionTimeout: 60, minIdleSession: 2 }, idempotencyKey: "anytls-ok" });
    assert.equal(ok.statusCode, 202, ok.body);
    const request = decodeRequest(ctx.execParams.command);
    assert.deepEqual(request.instance.options, { sni: "a.example.com", paddingScheme: scheme, idleSessionCheckInterval: 20, idleSessionTimeout: 60, minIdleSession: 2 });
  });
});

test("AnyTLS idle-session options reach Mihomo and sing-box subscriptions", () => {
  const { buildSubscription } = require("../kns/subscription");
  const node = { id: "any", machineUuid: "m", name: "any1", protocol: "anytls", enabled: true, publish: true, listen: { port: 8443, transport: "tcp" }, endpoint: { host: "any.example.com", port: 8443 },
    credential: { type: "password", value: "pw" }, tls: { security: "tls", sni: "any.example.com" }, options: { idleSessionCheckInterval: 20, idleSessionTimeout: 60, minIdleSession: 2 }, health: { state: "healthy" }, tags: [] };
  const dec = () => { throw new Error("plaintext"); };
  const mihomo = buildSubscription({ legacyNodes: [], instances: [node] }, { instanceIds: null }, "mihomo-full", dec).body;
  assert.match(mihomo, /type: "anytls"/);
  assert.match(mihomo, /idle-session-check-interval: 20/);
  assert.match(mihomo, /idle-session-timeout: 60/);
  assert.match(mihomo, /min-idle-session: 2/);
  const outbound = JSON.parse(buildSubscription({ legacyNodes: [], instances: [node] }, { instanceIds: null }, "singbox-full", dec).body).outbounds.find((item) => item.type === "anytls");
  assert.equal(outbound.idle_session_check_interval, "20s");
  assert.equal(outbound.idle_session_timeout, "60s");
  assert.equal(outbound.min_idle_session, 2);
  const plain = { ...node, options: {} };
  const bare = JSON.parse(buildSubscription({ legacyNodes: [], instances: [plain] }, { instanceIds: null }, "singbox-full", dec).body).outbounds.find((item) => item.type === "anytls");
  assert.equal("idle_session_timeout" in bare, false, "defaults are not written out");
});

test("AnyTLS TLS leaves SNI selection to OneBox when omitted", async () => {
  await withPlugin(async ({ post, ctx, baseUuid }) => {
    assert.equal((await post({ action: "setup.complete", publicBaseUrl: "https://monitor.example", defaultNode: { protocol: "vless", listenPort: 443 }, autoProvisionNewProbes: false })).statusCode, 200);
    const result = await post({ action: "install", machineUuid: baseUuid, protocol: "anytls", listenPort: 18443, options: { security: "tls" }, confirm: true, idempotencyKey: "auto-tls-sni" });
    assert.equal(result.statusCode, 202, result.body);
    assert.equal(decodeRequest(ctx.execParams.command).instance.options.sni, "");
  });
});

test("AnyTLS accepts security=reality without an SNI, and rejects what Reality cannot carry", async () => {
  await withPlugin(async ({ post, ctx, baseUuid }) => {
    assert.equal((await post({ action: "setup.complete", publicBaseUrl: "https://monitor.example", defaultNode: { protocol: "vless", listenPort: 443 }, autoProvisionNewProbes: false })).statusCode, 200);
    const base = { action: "install", machineUuid: baseUuid, protocol: "anytls", listenPort: 18443, listenAddress: "::", confirm: true };
    const bad = [
      [{ security: "bogus", sni: "a.example.com" }, "invalid_security"],
      [{ security: "reality", allowInsecure: true }, "invalid_allow_insecure"],
      [{ security: "tls", sni: "not a host" }, "invalid_sni"],
    ];
    for (const [options, code] of bad) {
      const res = await post({ ...base, options, idempotencyKey: "r-bad-" + code + JSON.stringify(options) });
      assert.equal(res.statusCode, 400, JSON.stringify(options) + res.body);
      assert.equal(JSON.parse(res.body).error.code, code, JSON.stringify(options));
    }
    for (const protocol of ["hysteria2", "tuic"]) {
      const res = await post({ ...base, protocol, options: { security: "reality", sni: "a.example.com" }, idempotencyKey: "r-other-" + protocol });
      assert.equal(res.statusCode, 400, protocol + res.body);
    }
    ctx.execParams = null;
    const ok = await post({ ...base, options: { security: "reality", fingerprint: "chrome", handshakePort: 443 }, idempotencyKey: "r-ok" });
    assert.equal(ok.statusCode, 202, ok.body);
    const request = decodeRequest(ctx.execParams.command);
    assert.equal(request.instance.protocol, "anytls");
    assert.equal(request.instance.options.security, "reality");
    assert.equal("sni" in request.instance.options && request.instance.options.sni !== "", false, "AnyTLS Reality keeps SNI optional");
  });
});

test("AnyTLS + Reality reaches sing-box, URI and v2rayN outputs and is skipped by Mihomo-family clients", () => {
  const { buildSubscription } = require("../kns/subscription");
  const make = (id, security, tls) => ({ id, machineUuid: "m", name: "n-" + id, protocol: "anytls", enabled: true, publish: true, listen: { port: 8443, transport: "tcp" }, endpoint: { host: "h.example.com", port: 8443 },
    credential: { type: "password", value: "pw" }, tls: Object.assign({ security, sni: "www.apache.org" }, tls || {}), options: {}, health: { state: "healthy" }, tags: [] });
  const state = { legacyNodes: [], instances: [make("a", "reality", { publicKey: "PUB", shortId: "abcd1234" }), make("b", "tls")] };
  const dec = () => { throw new Error("plaintext"); };
  const build = (format) => buildSubscription(state, { instanceIds: null }, format, dec);
  const outbound = JSON.parse(build("singbox-full").body).outbounds.find((item) => item.tag === "n-a");
  assert.deepEqual(outbound.tls.reality, { enabled: true, public_key: "PUB", short_id: "abcd1234" });
  assert.equal(outbound.tls.utls.fingerprint, "chrome");
  const lines = Buffer.from(build("v2rayn").body, "base64").toString("utf8").split("\n").filter(Boolean);
  assert.equal(lines.length, 2);
  const uri = lines.find((line) => line.includes("security=reality"));
  assert.match(uri, /^anytls:\/\/pw@h\.example\.com:8443\?/);
  for (const part of ["pbk=PUB", "sid=abcd1234", "fp=chrome", "sni=www.apache.org"]) assert.ok(uri.includes(part), part);
  assert.equal(uri.includes("insecure"), false);
  for (const format of ["mihomo-full", "mihomo-provider", "stash", "loon", "shadowrocket"]) {
    const result = build(format);
    const body = format === "shadowrocket" ? Buffer.from(result.body, "base64").toString("utf8") : result.body;
    assert.equal(/reality|pbk=PUB|PUB/.test(body), false, format + " must not carry the Reality node");
    assert.equal(result.successCount, 1, format);
    assert.equal(result.skippedCount, 1, format);
  }
});
