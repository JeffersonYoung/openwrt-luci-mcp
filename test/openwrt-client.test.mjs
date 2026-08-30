import assert from "node:assert/strict";
import http from "node:http";
import test from "node:test";

import { OpenWrtClient, sanitizeForModel } from "../src/openwrt-client.mjs";

test("rejects plain HTTP unless explicitly allowed", () => {
  assert.throws(
    () => new OpenWrtClient({ url: "http://router.example.invalid", password: "test" }),
    /Plain HTTP is disabled/,
  );
});

test("logs in once and calls a read-only ubus method", async (t) => {
  let loginCount = 0;
  const server = http.createServer(async (request, response) => {
    const chunks = [];
    for await (const chunk of request) chunks.push(chunk);
    const body = JSON.parse(Buffer.concat(chunks).toString("utf8"));

    let result;
    if (body.method === "call" && body.params[1] === "session" && body.params[2] === "login") {
      loginCount += 1;
      assert.equal(body.params[3].username, "root");
      result = [0, {
        ubus_rpc_session: "a".repeat(32),
        expires: 300,
      }];
    } else {
      assert.equal(body.params[0], "a".repeat(32));
      assert.deepEqual(body.params.slice(1), ["system", "board", {}]);
      result = [0, { model: "Mock Router" }];
    }

    response.setHeader("content-type", "application/json");
    response.end(JSON.stringify({ jsonrpc: "2.0", id: body.id, result }));
  });
  await new Promise((resolve) => server.listen(0, "localhost", resolve));
  t.after(() => server.close());

  const address = server.address();
  const client = new OpenWrtClient({
    url: `http://localhost:${address.port}`,
    username: "root",
    password: "test-only",
    allowInsecureHttp: true,
  });

  assert.deepEqual(await client.call("system", "board"), { model: "Mock Router" });
  assert.deepEqual(await client.call("system", "board"), { model: "Mock Router" });
  assert.equal(loginCount, 1);
});

test("redacts likely secrets before returning data to the model", () => {
  assert.deepEqual(
    sanitizeForModel({ password: "p", nested: { token: "t", public_key: "safe" } }),
    { password: "[REDACTED]", nested: { token: "[REDACTED]", public_key: "safe" } },
  );
});
