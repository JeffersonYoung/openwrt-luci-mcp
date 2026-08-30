import { McpServer } from "@modelcontextprotocol/server";
import * as z from "zod/v4";

import { OpenWrtClient, sanitizeForModel } from "./openwrt-client.mjs";
import {
  buildClientSummary,
  filterPackages,
  iwinfoDevices,
  parseNeighborOutput,
  passiveDiagnostics,
  securityAudit,
  summarizeFirewall,
  summarizeNftables,
  tailLines,
  wirelessInterfaces,
} from "./router-analysis.mjs";

const READ_ONLY_UBUS_OBJECTS = Object.freeze([
  "system",
  "network.interface",
  "network.device",
  "luci-rpc",
  "luci",
  "iwinfo",
  "service",
  "log",
  "rpc-sys",
  "uci",
  "file",
]);

const DEVICE_NAME = /^[A-Za-z0-9_.:@-]{1,64}$/;
const READ_ONLY_ANNOTATIONS = Object.freeze({
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
});

export function clientFromEnvironment(env = process.env) {
  return new OpenWrtClient({
    url: env.OPENWRT_URL,
    username: env.OPENWRT_USERNAME ?? "root",
    password: env.OPENWRT_PASSWORD,
    allowInsecureHttp: env.OPENWRT_ALLOW_INSECURE_HTTP === "1",
    timeoutMs: parseBoundedInteger(env.OPENWRT_TIMEOUT_MS, 10_000, 1_000, 60_000),
  });
}

export function createServer(client = clientFromEnvironment()) {
  const server = new McpServer(
    { name: "openwrt-luci-readonly", version: "0.2.0" },
    {
      instructions:
        "Read-only OpenWrt status and diagnostic tools over LuCI HTTP /ubus/. No arbitrary ubus, shell, reboot, UCI mutation, or credential tools are exposed.",
    },
  );

  register(server, "router_capabilities", {
    description: "List method signatures for the read-only ubus objects allowed by this MCP server.",
    inputSchema: z.object({}),
  }, async () => client.list(READ_ONLY_UBUS_OBJECTS));

  register(server, "router_system_info", {
    description: "Get board, firmware, kernel, load, memory, uptime, and LuCI version information.",
    inputSchema: z.object({}),
  }, async () => {
    const [board, info, version] = await Promise.all([
      client.call("system", "board"),
      client.call("system", "info"),
      client.call("luci", "getVersion"),
    ]);
    return { board, info, version };
  });

  register(server, "router_interfaces", {
    description: "Get the current status of all logical network interfaces.",
    inputSchema: z.object({}),
  }, async () => client.call("network.interface", "dump"));

  register(server, "router_network_device", {
    description: "Get status and counters for one network device such as eth0 or br-lan.",
    inputSchema: z.object({
      name: z.string().regex(DEVICE_NAME).describe("Network device name, for example eth0 or br-lan"),
    }),
  }, async ({ name }) => client.call("network.device", "status", { name }));

  register(server, "router_dhcp_leases", {
    description: "Get current DHCPv4 and DHCPv6 leases.",
    inputSchema: z.object({}),
  }, async () => client.call("luci-rpc", "getDHCPLeases"));

  register(server, "router_known_hosts", {
    description: "Get LuCI host hints that correlate hostnames, IP addresses, and MAC addresses.",
    inputSchema: z.object({}),
  }, async () => client.call("luci-rpc", "getHostHints"));

  register(server, "router_wifi_overview", {
    description: "Get configured wireless radios and networks without returning UCI secrets.",
    inputSchema: z.object({}),
  }, async () => client.call("luci-rpc", "getWirelessDevices"));

  register(server, "router_wifi_clients", {
    description: "List clients associated with one wireless interface, for example phy1-ap0.",
    inputSchema: z.object({
      device: z.string().regex(DEVICE_NAME).describe("Wireless interface name, for example phy1-ap0"),
    }),
  }, async ({ device }) => client.call("iwinfo", "assoclist", { device }));

  register(server, "router_services", {
    description: "Get procd service status. This tool cannot start, stop, or restart services.",
    inputSchema: z.object({}),
  }, async () => client.call("service", "list"));

  register(server, "router_processes", {
    description: "Get a bounded snapshot of running processes.",
    inputSchema: z.object({
      limit: z.number().int().min(1).max(500).default(100),
    }),
  }, async ({ limit }) => {
    const data = await client.call("luci", "getProcessList");
    if (Array.isArray(data?.result)) data.result = data.result.slice(0, limit);
    return data;
  });

  register(server, "router_realtime_stats", {
    description: "Get LuCI bandwidth, wireless, conntrack, or load samples.",
    inputSchema: z.object({
      mode: z.enum(["interface", "wireless", "conntrack", "load"]),
      device: z.string().regex(DEVICE_NAME).optional(),
    }).superRefine((value, ctx) => {
      if ((value.mode === "interface" || value.mode === "wireless") && !value.device) {
        ctx.addIssue({ code: "custom", path: ["device"], message: "device is required for this mode" });
      }
    }),
  }, async ({ mode, device }) => client.call("luci", "getRealtimeStats", { mode, device: device ?? "" }));

  register(server, "router_routes", {
    description: "Get active IPv4/IPv6 routes and policy rules using fixed read-only ip commands.",
    inputSchema: z.object({}),
  }, async () => {
    const [route4, rule4, route6, rule6] = await Promise.all([
      client.call("file", "exec", { command: "/sbin/ip", params: ["-4", "route", "show", "table", "all"] }),
      client.call("file", "exec", { command: "/sbin/ip", params: ["-4", "rule", "show"] }),
      client.call("file", "exec", { command: "/sbin/ip", params: ["-6", "route", "show", "table", "all"] }),
      client.call("file", "exec", { command: "/sbin/ip", params: ["-6", "rule", "show"] }),
    ]);
    return {
      ipv4: { routes: tailLines(route4.stdout, 2000), rules: tailLines(rule4.stdout, 500) },
      ipv6: { routes: tailLines(route6.stdout, 2000), rules: tailLines(rule6.stdout, 500) },
    };
  });

  register(server, "router_neighbors", {
    description: "Get the current IPv4 ARP and IPv6 NDP neighbor tables using two fixed read-only ip commands.",
    inputSchema: z.object({}),
  }, async () => {
    const [v4, v6] = await Promise.all([
      client.call("file", "exec", { command: "/sbin/ip", params: ["-4", "neigh", "show"] }),
      client.call("file", "exec", { command: "/sbin/ip", params: ["-6", "neigh", "show"] }),
    ]);
    return [...parseNeighborOutput(v4.stdout, 4), ...parseNeighborOutput(v6.stdout, 6)];
  });

  register(server, "router_firewall_status", {
    description: "Get a read-only summary of firewall defaults, zones, forwardings, redirects, and rules from UCI.",
    inputSchema: z.object({}),
  }, async () => {
    const [configured, runtime] = await Promise.all([
      client.call("uci", "get", { config: "firewall" }),
      client.call("file", "exec", { command: "/usr/sbin/nft", params: ["--terse", "--json", "list", "ruleset"] }),
    ]);
    return { configured: summarizeFirewall(configured), runtime: summarizeNftables(runtime.stdout) };
  });

  register(server, "router_wifi_scan", {
    description: "Scan nearby Wi-Fi networks on one interface or every interface reported by iwinfo without changing wireless configuration.",
    inputSchema: z.object({ device: z.string().regex(DEVICE_NAME).optional().describe("Optional wireless interface, for example phy1-ap0") }),
  }, async ({ device }) => {
    const devices = device ? [device] : iwinfoDevices(await client.call("iwinfo", "devices"));
    return Promise.all(devices.map(async (name) => ({ device: name, results: await client.call("iwinfo", "scan", { device: name }) })));
  });

  register(server, "router_logs", {
    description: "Read a bounded tail of system or kernel logs. Kernel access uses only the fixed command /bin/dmesg -r.",
    inputSchema: z.object({ source: z.enum(["system", "kernel"]), lines: z.number().int().min(1).max(500).default(100) }),
  }, async ({ source, lines }) => {
    if (source === "system") {
      const data = await client.call("log", "read", { lines, stream: false, oneshot: true });
      return { source, lines: tailLines(data?.lines ?? data?.result ?? data, lines) };
    }
    const data = await client.call("file", "exec", { command: "/bin/dmesg", params: ["-r"] });
    return { source, lines: tailLines(data.stdout, lines) };
  });

  register(server, "router_connections", {
    description: "Get a bounded snapshot of active conntrack entries.",
    inputSchema: z.object({ limit: z.number().int().min(1).max(1000).default(200) }),
  }, async ({ limit }) => {
    const data = await client.call("luci", "getConntrackList");
    if (Array.isArray(data?.result)) data.result = data.result.slice(0, limit);
    else if (Array.isArray(data)) return data.slice(0, limit);
    return data;
  });

  register(server, "router_storage", {
    description: "Get mounted filesystems with total, available, and free byte counts.",
    inputSchema: z.object({}),
  }, async () => client.call("luci", "getMountPoints"));

  register(server, "router_packages", {
    description: "Search the installed/world package list and return a bounded result.",
    inputSchema: z.object({ query: z.string().max(80).optional(), limit: z.number().int().min(1).max(500).default(100) }),
  }, async ({ query, limit }) => filterPackages(await client.call("rpc-sys", "packagelist", { all: false }), query, limit));

  register(server, "router_time_status", {
    description: "Get router local time, uptime, timezone-related system configuration, and time service status.",
    inputSchema: z.object({}),
  }, async () => {
    const [localtime, info, systemConfig, services] = await Promise.all([
      client.call("luci", "getLocaltime"),
      client.call("system", "info"),
      client.call("uci", "get", { config: "system" }),
      client.call("service", "list", { name: "sysntpd" }),
    ]);
    return { localtime, uptime: info.uptime, system: systemConfig, time_service: services };
  });

  register(server, "router_network_diagnostics", {
    description: "Perform passive diagnostics of WAN state, addressing, DNS, default routes, uptime, and Wi-Fi without sending probes.",
    inputSchema: z.object({}),
  }, async () => {
    const [interfaces, info, wifi] = await Promise.all([
      client.call("network.interface", "dump"),
      client.call("system", "info"),
      client.call("luci-rpc", "getWirelessDevices"),
    ]);
    return passiveDiagnostics(interfaces, info, wifi);
  });

  register(server, "router_security_audit", {
    description: "Run a read-only audit for unsafe WAN input, management port forwards, HTTP-only LuCI, and SSH password authentication.",
    inputSchema: z.object({}),
  }, async () => {
    const [firewall, uhttpd, dropbear] = await Promise.all([
      client.call("uci", "get", { config: "firewall" }),
      client.call("uci", "get", { config: "uhttpd" }),
      client.call("uci", "get", { config: "dropbear" }),
    ]);
    return securityAudit(firewall, uhttpd, dropbear);
  });

  register(server, "router_client_summary", {
    description: "Merge DHCP leases, LuCI host hints, and Wi-Fi associations into one client inventory.",
    inputSchema: z.object({}),
  }, async () => {
    const [leases, hints, devices] = await Promise.all([
      client.call("luci-rpc", "getDHCPLeases"),
      client.call("luci-rpc", "getHostHints"),
      client.call("iwinfo", "devices"),
    ]);
    const interfaces = iwinfoDevices(devices);
    const associations = await Promise.all(interfaces.map(async (iface) => ({
      interface: iface,
      data: await client.call("iwinfo", "assoclist", { device: iface }),
    })));
    return buildClientSummary(leases, hints, associations);
  });

  return server;
}

function register(server, name, config, handler) {
  server.registerTool(
    name,
    { ...config, annotations: READ_ONLY_ANNOTATIONS },
    async (args) => {
      try {
        const value = sanitizeForModel(await handler(args));
        let text = JSON.stringify(value, null, 2);
        if (Buffer.byteLength(text, "utf8") > 256 * 1024) {
          text = `${text.slice(0, 256 * 1024)}\n[TRUNCATED]`;
        }
        return { content: [{ type: "text", text }] };
      } catch (error) {
        return {
          isError: true,
          content: [{ type: "text", text: safeErrorMessage(error) }],
        };
      }
    },
  );
}

function safeErrorMessage(error) {
  const message = error instanceof Error ? error.message : String(error);
  return message.replace(/[a-f0-9]{32}/gi, "[REDACTED_SESSION]");
}

function parseBoundedInteger(value, fallback, min, max) {
  const number = Number(value ?? fallback);
  return Number.isInteger(number) && number >= min && number <= max ? number : fallback;
}
