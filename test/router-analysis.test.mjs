import assert from "node:assert/strict";
import test from "node:test";

import {
  buildClientSummary,
  extractRoutes,
  filterPackages,
  iwinfoDevices,
  parseNeighborOutput,
  passiveDiagnostics,
  securityAudit,
  summarizeFirewall,
  summarizeNftables,
  tailLines,
} from "../src/router-analysis.mjs";

test("extracts routes and interface ownership", () => {
  assert.deepEqual(extractRoutes({ interface: [{ interface: "wan", route: [{ target: "default", mask: 0, nexthop: "example-gateway" }] }] }), [
    { interface: "wan", family: 4, target: "default", mask: 0, nexthop: "example-gateway" },
  ]);
});

test("parses neighbor output without invoking arbitrary commands", () => {
  assert.deepEqual(parseNeighborOutput("client-address dev br-lan lladdr EXAMPLE-MAC REACHABLE\n", 4), [
    { family: 4, address: "client-address", device: "br-lan", mac: "EXAMPLE-MAC", state: "REACHABLE" },
  ]);
});

test("bounds logs and package results", () => {
  assert.deepEqual(tailLines("a\nb\nc\n", 2), ["b", "c"]);
  assert.deepEqual(filterPackages({ dnsmasq: "2.91", firewall4: "2025" }, "dns", 10), [{ name: "dnsmasq", version: "2.91" }]);
});

test("summarizes firewall and flags risky WAN input", () => {
  const payload = { values: {
    defaults: { ".type": "defaults", input: "REJECT" },
    wan: { ".type": "zone", name: "wan", input: "ACCEPT" },
    ssh: { ".type": "redirect", name: "ssh", dest_port: "22" },
  } };
  assert.equal(summarizeFirewall(payload).zones[0].name, "wan");
  const audit = securityAudit(payload, { values: { main: { ".type": "uhttpd", listen_http: ["lan-http"] } } }, { values: {} });
  assert.deepEqual(audit.findings.map((item) => item.code), ["wan_input_accept", "management_port_forward", "http_without_https"]);
  assert.deepEqual(summarizeNftables(JSON.stringify({ nftables: [
    { table: { family: "inet", name: "fw4" } },
    { chain: { family: "inet", table: "fw4", name: "input", hook: "input", policy: "drop" } },
    { rule: { family: "inet", table: "fw4", chain: "input" } },
  ] })), {
    available: true,
    table_count: 1,
    chain_count: 1,
    rule_count: 1,
    set_count: 0,
    tables: [{ family: "inet", name: "fw4" }],
    chains: [{ family: "inet", table: "fw4", name: "input", hook: "input", policy: "drop", type: undefined, prio: undefined }],
  });
});

test("normalizes iwinfo devices and merges client data", () => {
  assert.deepEqual(iwinfoDevices({ devices: ["phy0-ap0", "bad name"] }), ["phy0-ap0"]);
  const clients = buildClientSummary(
    { dhcp_leases: [{ macaddr: "EXAMPLE-MAC", ipaddr: "client-address", hostname: "example-client" }] },
    {},
    [{ interface: "phy0-ap0", data: { results: [{ mac: "EXAMPLE-MAC", signal: -50 }] } }],
  );
  assert.equal(clients[0].hostname, "example-client");
  assert.equal(clients[0].wifi.signal, -50);
});

test("passive diagnostics detects a healthy WAN", () => {
  const result = passiveDiagnostics({ interface: [{
    interface: "wan", up: true, "ipv4-address": [{ address: "wan-address" }], "dns-server": ["dns-server"], route: [{ target: "default", mask: 0 }],
  }] }, { uptime: 3600 }, { network: { ifname: "phy1-ap0" } });
  assert.equal(result.healthy, true);
  assert.deepEqual(result.findings, []);
});
