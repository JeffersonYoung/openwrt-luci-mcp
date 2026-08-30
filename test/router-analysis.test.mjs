import assert from "node:assert/strict";
import test from "node:test";

import {
  buildInterfaceDetails,
  buildPackageCatalog,
  buildPortStatus,
  buildWifiDetails,
  buildClientSummary,
  diagnosticCommand,
  extractRoutes,
  filterNftables,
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

test("builds LuCI interface details with device and DHCPv6 state", () => {
  const result = buildInterfaceDetails({ interface: [{
    interface: "wan6", proto: "dhcpv6", up: true, l3_device: "wan-device",
    "ipv6-address": [{ address: "example-v6" }], "ipv6-prefix": [{ address: "example-prefix" }],
    "dns-server": ["example-dns"],
  }] }, "wan6", { "wan-device": { carrier: true, speed: 2500 } }, { "wan-device": { age: 30 } });
  assert.equal(result.supported, true);
  assert.equal(result.device_status.speed, 2500);
  assert.deepEqual(result.delegated_prefixes, [{ address: "example-prefix" }]);
  assert.deepEqual(result.dhcpv6, { age: 30 });
});

test("maps LuCI ports through bridges, networks, and firewall zones", () => {
  const result = buildPortStatus({
    builtinPorts: [{ role: "lan", device: "lan1", label: "LAN 1" }],
    networkConfig: { values: {
      bridge: { ".type": "device", type: "bridge", name: "br-lan", ports: ["lan1", "lan2"] },
      lan: { ".type": "interface", ".name": "lan", device: "br-lan" },
    } },
    firewallConfig: { values: { lan: { ".type": "zone", name: "lan", network: ["lan"] } } },
    deviceStates: { lan1: { carrier: true, speed: 1000, duplex: "full", statistics: { rx_errors: 0 } } },
  });
  assert.deepEqual(result[0].networks, ["lan"]);
  assert.deepEqual(result[0].zones, ["lan"]);
  assert.equal(result[0].speed_mbps, 1000);
});

test("normalizes detailed Wi-Fi status", () => {
  const result = buildWifiDetails({ radio0: { up: true } }, [{
    device: "phy0-ap0",
    info: { supported: true, value: { channel: 36, country: "US" } },
    frequencies: { supported: true, value: { results: [{ channel: 36 }] } },
    associations: { supported: true, value: { results: [{ mac: "EXAMPLE-MAC", rx: { rate: 1200 } }] } },
  }]);
  assert.equal(result.interfaces[0].info.channel, 36);
  assert.equal(result.interfaces[0].associations[0].rx.rate, 1200);
});

test("parses APK and OPKG catalogs and paginates results", () => {
  const installed = JSON.stringify([{ name: "dnsmasq", version: "1" }, { name: "firewall4", version: "2" }]);
  const available = "Package: dnsmasq\nVersion: 2\nDescription: DNS service\n\nPackage: nftables\nVersion: 3\n";
  const page = buildPackageCatalog(installed, available, { scope: "all", query: "dns", offset: 0, limit: 1 });
  assert.equal(page.total, 1);
  assert.equal(page.items[0].installed.version, "1");
  assert.equal(page.items[0].available.version, "2");
});

test("filters and paginates nftables runtime entries", () => {
  const result = filterNftables({ nftables: [
    { rule: { family: "inet", table: "fw4", chain: "input", handle: 1, expr: [{ counter: { packets: 4, bytes: 80 } }] } },
    { rule: { family: "inet", table: "fw4", chain: "forward", handle: 2 } },
    { set: { family: "inet", table: "fw4", name: "blocked" } },
  ] }, { chain: "input", offset: 0, limit: 1 });
  assert.equal(result.total, 1);
  assert.equal(result.items[0].handle, 1);
  assert.deepEqual(result.items[0].expression[0].counter, { packets: 4, bytes: 80 });
});

test("builds only fixed LuCI diagnostic commands and rejects option injection", () => {
  assert.deepEqual(diagnosticCommand({ operation: "ping", family: 4, target: "router.example.invalid" }), {
    candidates: ["/bin/ping", "/usr/bin/ping"],
    params: ["-4", "-c", "5", "-W", "1", "router.example.invalid"],
  });
  assert.deepEqual(diagnosticCommand({ operation: "traceroute", family: 6, target: "2001:db8::1" }).params, ["-q", "1", "-w", "2", "-n", "2001:db8::1"]);
  for (const target of ["-f", "host name", "host;reboot", "host$(id)", "host\\name", "host/name", "x".repeat(254)]) {
    assert.throws(() => diagnosticCommand({ operation: "ping", family: 4, target }), /target must/);
  }
  assert.throws(() => diagnosticCommand({ operation: "ping", family: 5, target: "router.example.invalid" }), /family/);
});
