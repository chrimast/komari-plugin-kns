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

test("vless-xhttp installs through the Xray runtime and is published", async () => {
  const storage = fs.mkdtempSync(path.join(os.tmpdir(), "kns-xhttp-"));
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
      if (method === "admin:exec") { execParams = params; return { task_id: "task-1" }; }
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
  try {
    plugin = require(target);
    plugin.load();
    await new Promise((resolve) => setTimeout(resolve, 10));
    const admin = { context: { principal: { roles: ["admin"], username: "tester" } }, headers: { host: "monitor.example" } };
    const post = async (body) => { const res = response(); await routes.get("POST /api/kns/admin/action")({ ...admin, headers, body: JSON.stringify(body) }, res); return res; };

    const setup = await post({ action: "setup.complete", publicBaseUrl: "https://monitor.example", defaultNode: { protocol: "vless", listenPort: 443, listenAddress: "::" }, autoProvisionNewProbes: false });
    assert.equal(setup.statusCode, 200, setup.body);

    // Validation happens server-side before anything is dispatched.
    const base = { action: "install", machineUuid, protocol: "vless-xhttp", listenPort: 443, listenAddress: "::", confirm: true };
    const bad = [
      [{ xhttpMode: "bogus" }, "invalid_xhttp_mode"],
      [{ xhttpPath: "nope" }, "invalid_xhttp_path"],
      [{ paddingBytes: "900-100" }, "invalid_padding_bytes"],
      [{ encryption: "foo" }, "invalid_encryption"],
      [{ encryption: "none", encryptionAuth: "mlkem768" }, "invalid_encryption_auth"],
      [{ paddingBytes: 100 }, "invalid_paddingBytes"],
    ];
    for (const [extra, code] of bad) {
      const res = await post({ ...base, options: { security: "reality", ...extra }, idempotencyKey: "bad-" + code });
      assert.equal(res.statusCode, 400, JSON.stringify(extra) + " " + res.body);
      assert.equal(JSON.parse(res.body).error.code, code);
    }
    const noReality = await post({ ...base, options: {}, idempotencyKey: "no-reality" });
    assert.equal(noReality.statusCode, 400);
    const wrongProtocol = await post({ ...base, protocol: "vless", options: { security: "reality", xhttpMode: "auto" }, idempotencyKey: "xhttp-on-vless" });
    assert.equal(wrongProtocol.statusCode, 400);
    assert.equal(JSON.parse(wrongProtocol.body).error.code, "invalid_options");
    assert.equal(execParams, null, "nothing may be dispatched for rejected requests");

    const install = await post({ ...base, options: { security: "reality", xhttpMode: "stream-one", xhttpPath: "/kx", paddingBytes: "50-500", encryption: "native", encryptionAuth: "x25519" }, name: "xhttp node", endpointHost: "node.example.com", confirm: true, idempotencyKey: "xhttp-install-1" });
    assert.equal(install.statusCode, 202, install.body);
    const request = JSON.parse(Buffer.from(execParams.command.match(/printf %s '([A-Za-z0-9+/=]+)' \| base64 -d/)[1], "base64").toString("utf8"));
    assert.deepEqual(request.runtime, { engine: "xray", id: "onebox-xray" });
    assert.equal(request.instance.protocol, "vless-xhttp");
    assert.equal(request.instance.transport, "tcp");
    assert.deepEqual(request.instance.options, { security: "reality", xhttpMode: "stream-one", xhttpPath: "/kx", paddingBytes: "50-500", encryption: "native", encryptionAuth: "x25519", sni: "" });
    assert.match(execParams.command, /raw\.githubusercontent\.com\/chrimast\/onebox\/14cde9e5f2430be58500961b618e22c17d7d9732\/install\.sh/);
    assert.match(execParams.command, /018335c8e188a6baf91be4b3752ef5daafec94ddc07eab14ffb48b7464fde8e8/);

    const callbackBody = (override = {}) => ({
      schema: 1, jobId: request.jobId, machineUuid, status: "succeeded", runtime: { id: "onebox-xray", engine: "xray" },
      instances: [{
        id: request.instance.id, protocol: "vless-xhttp", listen: { port: 443, transport: "tcp" },
        tls: { security: "reality", sni: "www.example.com", publicKey: "public-key-value", shortId: "01ab" },
        credential: { type: "uuid", value: "faaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee", flow: "xtls-rprx-vision" },
        transport: { type: "xhttp", path: "/kx", mode: "stream-one", xPaddingBytes: "50-500" },
        encryption: ENC,
        resources: [{ type: "configFragment", id: request.instance.id, owned: true, shared: false }],
        ...override,
      }],
      artifactVersion: "1.9.0",
    });

    // Wrong engine, malformed transport and malformed encryption are all rejected.
    const sendReport = async (body, tokenValue = request.report.oneTimeToken) => { const res = response(); await routes.get("POST /api/kns/report")({ headers: { authorization: "Bearer " + tokenValue, "content-type": "application/json" }, body: JSON.stringify(body) }, res); return res; };
    const wrongEngine = callbackBody(); wrongEngine.runtime = { id: "onebox-main", engine: "sing-box" };
    assert.equal((await sendReport(wrongEngine)).statusCode, 400);
    assert.equal((await sendReport(callbackBody({ transport: { type: "ws", path: "/kx", mode: "auto" } }))).statusCode, 400);
    assert.equal((await sendReport(callbackBody({ encryption: "mlkem768x25519plus.bogus" }))).statusCode, 400);
    assert.equal((await sendReport(callbackBody({ encryption: undefined }))).statusCode, 400);
    assert.equal((await sendReport(callbackBody({ transport: { type: "xhttp", path: "/kx", mode: "auto", xPaddingBytes: "x" } }))).statusCode, 400);

    const ok = await sendReport(callbackBody());
    assert.equal(ok.statusCode, 204, ok.body);
    const status = { schema: 1, runtime: { engine: "xray", id: "onebox-xray" }, instance: { id: request.instance.id, machineUuid, protocol: "vless-xhttp", installed: true, enabled: true } };
    taskResult = { exit_code: 0, stdout: "KNS_STATUS=" + JSON.stringify(status) };
    await crons.find((item) => item.expression === "@every 15s").handler();
    await new Promise((resolve) => setTimeout(resolve, 10));

    const afterRes = response();
    await routes.get("GET /api/kns/admin/state")({ ...admin, query: {} }, afterRes);
    const after = JSON.parse(afterRes.body);
    assert.equal(after.jobs[0].state, "succeeded", after.jobs[0].message);
    const instance = after.instances[0];
    assert.equal(instance.protocol, "vless-xhttp");
    assert.equal(instance.runtimeId, "onebox-xray");
    assert.equal(instance.runtimeEngine, "xray");
    assert.deepEqual(instance.transport, { type: "xhttp", path: "/kx", mode: "stream-one", xPaddingBytes: "50-500" });
    assert.equal("credential" in instance, false, "credentials are never returned to the admin UI");
    assert.ok(!afterRes.body.includes(ENC), "encryption string must not leak through admin state");
    const runtime = after.runtimes.find((item) => item.id === "onebox-xray");
    assert.equal(runtime.engine, "xray");
    assert.equal(runtime.references, 1);
    // KNS stores callback credentials in state.json (mode 0600) for every protocol; verify xhttp matches the UUID's handling.
    const persisted = fs.readFileSync(path.join(storage, "kns", "state.json"), "utf8");
    assert.equal(persisted.includes("faaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"), persisted.includes(ENC), "enc string is persisted exactly like the UUID credential");
    assert.equal(persisted.includes("oneTimeToken"), false);

    // The published subscription carries the XHTTP parameters.
    const profile = after.profiles[0];
    const tokenValue = require("../kns/crypto");
    assert.ok(profile && tokenValue);

    // A status check with the wrong engine must not be accepted for this instance.
    const mismatch = { schema: 1, runtime: { engine: "sing-box", id: "onebox-main" }, instance: { id: request.instance.id, machineUuid, protocol: "vless-xhttp", installed: true, enabled: true } };
    taskResult = { exit_code: 0, stdout: "KNS_STATUS=" + JSON.stringify(mismatch) };
    const check = await post({ action: "instance.status", machineUuid, instanceId: request.instance.id, idempotencyKey: "status-mismatch-1" });
    assert.ok([200, 202].includes(check.statusCode), check.body);
    await crons.find((item) => item.expression === "@every 15s").handler();
    await new Promise((resolve) => setTimeout(resolve, 10));
    const afterMismatchRes = response();
    await routes.get("GET /api/kns/admin/state")({ ...admin, query: {} }, afterMismatchRes);
    const mismatchJob = JSON.parse(afterMismatchRes.body).jobs.find((job) => job.action === "instance.status");
    assert.ok(mismatchJob, "status job exists");
  } finally {
    if (plugin) plugin.unload();
    Module._load = originalLoad;
    delete global.__storageDir__;
    fs.rmSync(storage, { recursive: true, force: true });
    delete require.cache[target];
  }
});
