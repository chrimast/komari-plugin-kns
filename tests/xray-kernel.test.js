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


test("the Xray kernel can be upgraded on its own runtime and is verified against the Xray version", async () => {
  const storage = fs.mkdtempSync(path.join(os.tmpdir(), "kns-xray-kernel-"));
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
  Module._load = function (request, parent, isMain) { if (request === "server") return mockServer; return originalLoad.call(this, request, parent, isMain); };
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
    assert.equal((await post({ action: "setup.complete", publicBaseUrl: "https://monitor.example", defaultNode: { protocol: "vless", listenPort: 443 }, autoProvisionNewProbes: false })).statusCode, 200);

    const status = (xrayVersion, xrayState = "active") => ({ schema: 1, adapterVersion: "1.9.0", runtime: { engine: "sing-box", id: "onebox-main", oneboxScriptVersion: "1.0.16", oneboxScriptSha256: "a".repeat(64), singBoxVersion: "unknown", serviceState: "inactive" },
      runtimes: [{ engine: "sing-box", id: "onebox-main" }, { engine: "xray", id: "onebox-xray", installed: !!xrayVersion, xrayVersion: xrayVersion || "", serviceState: xrayState }] });
    const discovery = { schema: 1, adapterVersion: "1.9.0", runtime: { engine: "sing-box", id: "onebox-main" }, instances: [], runtimes: [{ runtime: { engine: "xray", id: "onebox-xray" }, instances: [{ tag: "n1", protocol: "vless-xhttp", listen: { port: 8443, address: "::", transport: "tcp" }, managed: false, importable: true, options: { security: "reality", sni: "www.example.com" }, reason: "" }] }] };
    const scan = async (version) => {
      taskResult = { exit_code: 0, stdout: "KNS_DISCOVERY=" + JSON.stringify(discovery) + "\nKNS_RUNTIME_STATUS=" + JSON.stringify(status(version)) };
      assert.ok([200, 202].includes((await post({ action: "machine.discover", machineUuid, idempotencyKey: "scan-" + Math.random() })).statusCode));
      await tick();
    };

    // No Xray on the probe: refused before anything is dispatched.
    await scan("");
    execParams = null;
    const none = await post({ action: "runtime.kernel.update", machineUuid, engine: "xray", version: "latest", confirm: true, idempotencyKey: "xk-none" });
    assert.equal(none.statusCode, 409);
    assert.equal(JSON.parse(none.body).error.code, "xray_not_installed");
    assert.equal(execParams, null);

    await scan("26.11.8");
    assert.equal((await state()).machines[0].runtimeStatus.xrayVersion, "26.11.8");
    assert.equal((await post({ action: "runtime.kernel.update", machineUuid, engine: "bogus", version: "latest", confirm: true, idempotencyKey: "xk-bogus" })).statusCode, 400);
    assert.equal((await post({ action: "runtime.kernel.update", machineUuid, engine: "xray", version: "26.1.1", confirm: true, idempotencyKey: "xk-ver" })).statusCode, 400);
    assert.equal((await post({ action: "runtime.script.update", machineUuid, engine: "xray", confirm: true, idempotencyKey: "xk-script" })).statusCode, 400, "the script update has no engine");

    const started = await post({ action: "runtime.kernel.update", machineUuid, engine: "xray", version: "latest", confirm: true, idempotencyKey: "xk-1" });
    assert.equal(started.statusCode, 202, started.body);
    const request = JSON.parse(Buffer.from(execParams.command.match(/printf %s '([A-Za-z0-9+/=]+)' \| base64 -d/)[1], "base64").toString("utf8"));
    assert.equal(request.action, "update-kernel");
    assert.deepEqual(request.runtime, { engine: "xray", id: "onebox-xray" });
    assert.deepEqual(request.upgrade, { version: "latest" });

    const callback = (override = {}, runtime = { id: "onebox-xray", engine: "xray" }) => ({ schema: 1, jobId: request.jobId, machineUuid, status: "succeeded", runtime, instances: [],
      operationResult: { type: "kernel_update", requestedVersion: "latest", previousVersion: "26.11.8", xrayVersion: "26.11.9", serviceState: "active", ...override }, artifactVersion: "1.9.0" });
    const send = async (body) => { const res = response(); await routes.get("POST /api/kns/report")({ headers: { authorization: "Bearer " + request.report.oneTimeToken, "content-type": "application/json" }, body: JSON.stringify(body) }, res); return res; };
    assert.equal((await send(callback({}, { id: "onebox-main", engine: "sing-box" }))).statusCode, 400, "wrong runtime");
    assert.equal((await send(callback({ xrayVersion: "latest" }))).statusCode, 400, "malformed version");
    assert.equal((await send(callback({ serviceState: "weird" }))).statusCode, 400);
    assert.equal((await send(callback())).statusCode, 204);

    taskResult = { exit_code: 0, stdout: "KNS_RUNTIME_STATUS=" + JSON.stringify(status("26.11.9")) };
    await tick();
    const after = await state();
    const job = after.jobs.find((item) => item.id === request.jobId);
    assert.equal(job.state, "succeeded", job.message);
    assert.match(job.message, /Xray/);
    assert.equal(after.machines[0].runtimeStatus.xrayVersion, "26.11.9");
    assert.equal(after.machines[0].runtimeStatus.xrayServiceState, "active");

    // A reported version that the probe does not actually run is not accepted as success.
    const second = await post({ action: "runtime.kernel.update", machineUuid, engine: "xray", version: "latest", confirm: true, idempotencyKey: "xk-2" });
    assert.equal(second.statusCode, 202, second.body);
    const request2 = JSON.parse(Buffer.from(execParams.command.match(/printf %s '([A-Za-z0-9+/=]+)' \| base64 -d/)[1], "base64").toString("utf8"));
    const res2 = response();
    await routes.get("POST /api/kns/report")({ headers: { authorization: "Bearer " + request2.report.oneTimeToken, "content-type": "application/json" }, body: JSON.stringify({ ...callback({ previousVersion: "26.11.9", xrayVersion: "26.12.0" }), jobId: request2.jobId }) }, res2);
    assert.equal(res2.statusCode, 204);
    taskResult = { exit_code: 0, stdout: "KNS_RUNTIME_STATUS=" + JSON.stringify(status("26.11.9")) };
    await tick();
    const job2 = (await state()).jobs.find((item) => item.id === request2.jobId);
    assert.notEqual(job2.state, "succeeded", "version mismatch must not succeed");
  } finally {
    if (plugin) plugin.unload();
    Module._load = originalLoad;
    delete global.__storageDir__;
    fs.rmSync(storage, { recursive: true, force: true });
    delete require.cache[target];
  }
});
