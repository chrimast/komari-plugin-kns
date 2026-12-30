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
      if (method === "admin:getSpecificTaskResult") return ctx.result || null;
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
    assert.equal((await post({ action: "setup.complete", publicBaseUrl: "https://monitor.example", defaultNode: { protocol: "vless", listenPort: 443 }, autoProvisionNewProbes: false })).statusCode, 200);
    let seq = 0;
    const send = (options, extra = {}) => post({ action: "install", machineUuid: baseUuid, protocol: "hysteria2", listenPort: 443, confirm: true, options, idempotencyKey: "hop-test-" + ++seq, ...extra });
    const request = () => (ctx.lastRequest = decodeRequest(ctx.execParams.command));
    const report = async (fields) => {
      const { jobId, instance, report, runtime } = request();
      const node = { id: instance.id, protocol: instance.protocol, listen: { port: instance.listenPort, transport: instance.transport }, credential: { type: "password", value: "pw" }, tls: { security: "tls", sni: "node.example.com" }, resources: [{ owned: true, shared: false }], ...fields };
      const res = response();
      await routes.get("POST /api/kns/report")({ headers: { authorization: "Bearer " + report.oneTimeToken, "content-type": "application/json" }, body: JSON.stringify({ schema: 1, jobId, runtime, machineUuid: baseUuid, status: "succeeded", artifactVersion: "1.9.0", instances: [node] }) }, res);
      return res.statusCode;
    };
    const finish = async (fields) => {
      const { instance, runtime } = ctx.lastRequest;
      ctx.result = { exit_code: 0, stdout: "KNS_STATUS=" + JSON.stringify({ schema: 1, runtime, instance: { id: instance.id, machineUuid: baseUuid, protocol: instance.protocol, installed: true, enabled: true, ...fields } }) };
      await tick();
      ctx.result = null;
      return state();
    };
    await fn({ send, state, tick, ctx, request, report, finish });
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

const hop = { hopPorts: "20000-30000", hopInterval: 30 };
const marker = "# KNS_CAPABILITY_HY2_HOP_V1";

test("HY2 validates ranges, interval, protocol and NAT before dispatch", () => withPlugin(async ({ send, ctx }) => {
  for (const options of [
    ...["0-2", "1-65536", "1-1", "9-8", "1-443", "443-500", "1-900", "3:5", [1, 2]].map(hopPorts => ({ hopPorts })),
    ...[4, 3601, 30.5, "30", null].map(hopInterval => ({ ...hop, hopInterval })), { hopInterval: 30 }
  ]) assert.equal((await send(options)).statusCode, 400, JSON.stringify(options));
  assert.equal((await send(hop, { protocol: "tuic" })).statusCode, 400);
  for (const extra of [{ externalPort: 40443 }, { endpointHost: "node.example.com", endpointPort: 444 }]) {
    assert.equal(JSON.parse((await send(hop, extra)).body).error.code, "hop_nat_unsupported");
  }
  assert.equal(ctx.execParams, null);
}));

test("HY2 verifies callback, persists options, reserves UDP, reinstalls and explicitly clears", () => withPlugin(async ({ send, ctx, request, report, finish }) => {
  const res = await send({ hopPorts: hop.hopPorts });
  assert.equal(res.statusCode, 202, res.body);
  const instanceId = request().instance.id;
  assert.deepEqual(request().instance.options, { ...hop, sni: "" });
  const command = ctx.execParams.command;
  assert.ok(command.indexOf(marker) > command.indexOf('bash -n "$installer"') && command.indexOf(marker) < command.indexOf("KNS_BOOTSTRAP=started"));
  for (const fields of [{}, { options: { ...hop, hopInterval: 31 } }, { options: { hopPorts: "1-2" } }, { options: hop, client: { ...hop, hopInterval: 5 } }]) assert.equal(await report(fields), 400);
  assert.equal(await report({ client: { ...hop, password: "hidden" } }), 204);
  const saved = await finish({ options: hop });
  assert.equal(saved.jobs[0].state, "succeeded");
  assert.deepEqual(saved.instances[0].options, { ...hop, sni: "" });
  assert.ok(!JSON.stringify(saved.jobs).includes("hidden"));
  for (const [options, listenPort] of [[{}, 20000], [{ hopPorts: "30000-40000" }, 444], [{ hopPorts: "440-445" }, 446]]) {
    assert.equal(JSON.parse((await send(options, { listenPort })).body).error.code, "port_conflict");
  }
  assert.equal((await send(undefined, { action: "reinstall", instanceId })).statusCode, 202);
  assert.equal(request().instance.options.hopPorts, hop.hopPorts);
  assert.equal(await report({ options: hop }), 204);
  await finish({ options: hop });
  assert.equal((await send({ sni: "" }, { action: "reconfigure", instanceId })).statusCode, 202);
  assert.ok(ctx.execParams.command.includes(marker));
  assert.deepEqual(request().instance.options, { sni: "" });
  assert.equal(await report({ options: hop }), 400);
  assert.equal(await report({}), 204);
  assert.deepEqual((await finish({})).instances[0].options, { sni: "" });
}));

test("legacy single port needs no marker and rejects unexpected hops", () => withPlugin(async ({ send, ctx, report, finish }) => {
  assert.equal((await send({})).statusCode, 202);
  assert.ok(!ctx.execParams.command.includes(marker));
  assert.equal(await report({ options: hop }), 400);
  assert.equal(await report({}), 204);
  assert.equal((await finish({})).instances[0].options.hopPorts, undefined);
}));

test("status disagreement prevents registration", () => withPlugin(async ({ send, report, finish }) => {
  assert.equal((await send(hop)).statusCode, 202);
  assert.equal(await report({ options: hop }), 204);
  const result = await finish({ options: { ...hop, hopInterval: 5 } });
  assert.equal(result.jobs[0].state, "needs_reconcile");
  assert.equal(result.instances.length, 0);
}));

test("read-only status flags missing remote hop configuration without erasing local settings", () => withPlugin(async ({ send, request, report, finish }) => {
  assert.equal((await send(hop)).statusCode, 202);
  const instanceId = request().instance.id;
  assert.equal(await report({ options: hop }), 204);
  await finish({ options: hop });
  assert.equal((await send({}, { action: "instance.status", instanceId })).statusCode, 202);
  const result = await finish({});
  assert.equal(result.jobs.find(job => job.action === "instance.status").state, "needs_reconcile");
  assert.equal(result.instances[0].options.hopPorts, hop.hopPorts);
}));

test("old installer stops before bootstrap and reports an actionable error", () => withPlugin(async ({ send, ctx, tick, state }) => {
  assert.equal((await send(hop)).statusCode, 202);
  const guard = ctx.execParams.command.match(/grep -Fxq [^}]+\}/)[0];
  const { spawnSync } = require("node:child_process");
  const check = input => spawnSync("bash", ["-c", 'installer=-; ' + guard], { input, encoding: "utf8" });
  assert.equal(check(marker + "\n").status, 0);
  const old = check(marker + "0\n");
  assert.equal(old.status, 65);
  ctx.result = { exit_code: old.status, stdout: old.stdout };
  await tick();
  assert.match((await state()).jobs[0].message, /更新安装脚本/);
}));
