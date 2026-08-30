import assert from "node:assert/strict";
import test from "node:test";

import { buildToolResult, coverageForCapabilities, LUCI_PAGE_COVERAGE, requireUciPayload, SERVER_VERSION } from "../src/server.mjs";

test("returns backward-compatible text and MCP structured content", () => {
  const result = buildToolResult({ supported: true, items: [{ name: "example" }] });
  assert.deepEqual(JSON.parse(result.content[0].text), result.structuredContent);
  assert.equal(result.structuredContent.supported, true);
  assert.equal(LUCI_PAGE_COVERAGE.some((item) => item.page === "Network / Diagnostics"), true);
});

test("derives supported, partial, and unsupported LuCI pages from ubus signatures", () => {
  const pages = coverageForCapabilities({
    system: { board: {}, info: {} },
    "network.interface": { dump: {} },
    "network.device": { status: {} },
    luci: { getOdhcp6cStats: {} },
  });
  assert.equal(pages.find((item) => item.page === "Network / Interfaces").status, "supported");
  assert.equal(pages.find((item) => item.page === "Status / Overview").status, "partial");
  assert.equal(pages.find((item) => item.page === "System / Software").status, "unsupported");
});

test("oversized results return valid bounded JSON instead of truncation", () => {
  const result = buildToolResult({ data: "x".repeat(100) }, 50);
  assert.equal(result.isError, true);
  assert.doesNotThrow(() => JSON.parse(result.content[0].text));
  assert.match(result.structuredContent.error, /exceeds/);
});

test("publishes the v0.4 page matrix and rejects malformed UCI data", () => {
  assert.equal(SERVER_VERSION, "0.4.0");
  for (const page of ["Network / Routing", "Network / DHCP", "Network / DNS", "Network / Firewall Configuration", "Network / Switch/VLAN", "System / System"]) {
    assert.ok(LUCI_PAGE_COVERAGE.some((item) => item.page === page), page);
  }
  assert.deepEqual(requireUciPayload({ values: {} }, "network"), { values: {} });
  assert.throws(() => requireUciPayload({ result: [] }, "network"), /malformed data/);
});

