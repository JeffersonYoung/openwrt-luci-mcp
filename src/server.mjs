import { McpServer } from "@modelcontextprotocol/server";
import * as z from "zod/v4";

import { OpenWrtClient, sanitizeForModel } from "./openwrt-client.mjs";
import {
  analyzeNetworkConsistency,
  buildDhcpConfig,
  buildDnsConfig,
  buildFirewallConfig,
  buildInterfaceDetails,
  buildPackageCatalog,
  buildPortStatus,
  buildRoutingConfig,
  buildSystemSettings,
  buildVlanConfig,
  buildClientSummary,
  buildWifiDetails,
  diagnosticCommand,
  filterNftables,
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
  "network",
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

export const SERVER_VERSION = "0.4.0";

export const LUCI_PAGE_COVERAGE = Object.freeze([
  { page: "Status / Overview", tools: ["router_system_info", "router_interfaces", "router_port_status", "router_dhcp_leases", "router_wifi_details"], interfaces: ["system.*", "luci-rpc.*", "network.*", "iwinfo.*"], status: "supported" },
  { page: "Status / Realtime Graphs", tools: ["router_realtime_stats"], interfaces: ["luci.getRealtimeStats"], status: "supported" },
  { page: "Status / Routes", tools: ["router_routes", "router_neighbors"], interfaces: ["file.exec(/sbin/ip)"], status: "supported" },
  { page: "Status / System Log", tools: ["router_logs"], interfaces: ["log.read", "file.exec(/bin/dmesg)"], status: "supported" },
  { page: "Status / Processes", tools: ["router_processes"], interfaces: ["luci.getProcessList"], status: "supported" },
  { page: "Status / Firewall", tools: ["router_firewall_status", "router_nftables_rules"], interfaces: ["uci.get(firewall)", "file.exec(/usr/sbin/nft)"], status: "supported" },
  { page: "Network / Interfaces", tools: ["router_interfaces", "router_interface_details"], interfaces: ["network.interface.dump", "network.device.status", "luci.getOdhcp6cStats"], status: "supported" },
  { page: "Network / Switch/VLAN", tools: ["router_vlan_config", "router_port_status"], interfaces: ["uci.get(network)", "luci-rpc.getNetworkDevices"], status: "supported" },
  { page: "Network / Wireless", tools: ["router_wifi_overview", "router_wifi_details", "router_wifi_clients", "router_wifi_scan"], interfaces: ["luci-rpc.getWirelessDevices", "iwinfo.*"], status: "supported" },
  { page: "Network / Routing", tools: ["router_routing_config", "router_routes"], interfaces: ["uci.get(network)", "network.interface.dump", "file.read(/etc/iproute2/rt_tables)"], status: "supported" },
  { page: "Network / DHCP", tools: ["router_dhcp_config", "router_dhcp_leases"], interfaces: ["uci.get(dhcp)", "luci-rpc.getHostHints", "luci-rpc.getDUIDHints"], status: "supported" },
  { page: "Network / DNS", tools: ["router_dns_config"], interfaces: ["uci.get(dhcp)"], status: "supported" },
  { page: "Network / Diagnostics", tools: ["router_network_diagnostics", "router_run_diagnostic"], interfaces: ["file.exec(ping,traceroute,nslookup)"], status: "supported" },
  { page: "Network / Firewall Configuration", tools: ["router_firewall_config", "router_firewall_status"], interfaces: ["uci.get(firewall)", "uci.get(network)"], status: "supported" },
  { page: "System / System", tools: ["router_system_settings", "router_time_status"], interfaces: ["uci.get(system)", "luci.getTimezones", "service.list"], status: "supported" },
  { page: "System / Software", tools: ["router_packages", "router_package_catalog"], interfaces: ["rpc-sys.packagelist", "file.exec(package-manager-call)"], status: "supported" },
  { page: "System / Mount Points", tools: ["router_storage"], interfaces: ["luci.getMountPoints"], status: "supported" },
]);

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
    { name: "openwrt-luci-readonly", version: SERVER_VERSION },
    {
      instructions:
        "Read-only OpenWrt status and diagnostic tools over LuCI HTTP /ubus/. No arbitrary ubus, shell, reboot, UCI mutation, or credential tools are exposed.",
    },
  );

  register(server, "router_capabilities", {
    description: "List method signatures for the read-only ubus objects allowed by this MCP server.",
    inputSchema: z.object({}),
  }, async () => client.list(READ_ONLY_UBUS_OBJECTS));

  register(server, "router_luci_pages", {
    description: "List the standard LuCI pages represented by this MCP server and their implementation status.",
    inputSchema: z.object({}),
  }, async () => {
    const capabilities = await client.list(READ_ONLY_UBUS_OBJECTS);
    return { target: "OpenWrt LuCI 25.12", pages: coverageForCapabilities(capabilities) };
  });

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

  register(server, "router_routing_config", {
    description: "Get the configured LuCI IPv4/IPv6 routes and policy rules with logical-interface and routing-table context.",
    inputSchema: z.object({
      family: z.union([z.literal(4), z.literal(6)]).optional(),
      table: z.string().regex(/^[A-Za-z0-9_.:-]{1,32}$/).optional(),
      offset: z.number().int().min(0).default(0),
      limit: z.number().int().min(1).max(200).default(100),
    }),
  }, async (filters) => {
    const [networkConfig, interfaces, rtTables] = await Promise.all([
      client.call("uci", "get", { config: "network" }),
      client.call("network.interface", "dump"),
      client.optionalCall("file", "read", { path: "/etc/iproute2/rt_tables" }),
    ]);
    return buildRoutingConfig(requireUciPayload(networkConfig, "network"), interfaces, rtTables.supported ? rtTables.value : "", filters);
  });

  register(server, "router_interface_details", {
    description: "Get the read-only LuCI interface status view for one logical interface.",
    inputSchema: z.object({ interface: z.string().regex(DEVICE_NAME).describe("Logical interface name, for example wan or lan") }),
  }, async ({ interface: interfaceName }) => {
    const [dump, devices, odhcp] = await Promise.all([
      client.call("network.interface", "dump"),
      client.optionalCall("luci-rpc", "getNetworkDevices"),
      client.optionalCall("luci", "getOdhcp6cStats"),
    ]);
    return buildInterfaceDetails(
      dump,
      interfaceName,
      devices.supported ? devices.value : {},
      odhcp.supported ? odhcp.value : {},
    );
  });

  register(server, "router_port_status", {
    description: "Get the LuCI overview port table with bridge/VLAN, link, counters, zones, and optional PoE state.",
    inputSchema: z.object({}),
  }, async () => {
    const [builtin, board, networkConfig, firewallConfig] = await Promise.all([
      client.optionalCall("luci", "getBuiltinEthernetPorts"),
      client.optionalCall("luci-rpc", "getBoardJSON"),
      client.call("uci", "get", { config: "network" }),
      client.call("uci", "get", { config: "firewall" }),
    ]);
    const boardValue = board.supported ? board.value : {};
    const parsedBoard = typeof boardValue === "string" ? JSON.parse(boardValue) : boardValue;
    const portMetadata = builtin.supported ? (builtin.value?.result ?? builtin.value ?? []) : [];
    const fallbackPorts = portMetadata.length ? portMetadata : ["lan", "wan"].flatMap((role) => {
      const spec = parsedBoard?.network?.[role];
      return [].concat(spec?.ports ?? spec?.device ?? []).filter(Boolean).map((device) => ({ role, device }));
    });
    const states = Object.fromEntries(await Promise.all(fallbackPorts.map(async ({ device }) => {
      const result = await client.optionalCall("network.device", "status", { name: device });
      return [device, result.supported ? result.value : { supported: false, reason: result.reason }];
    })));
    return buildPortStatus({ builtinPorts: portMetadata, board: parsedBoard, networkConfig, firewallConfig, deviceStates: states });
  });

  register(server, "router_vlan_config", {
    description: "Get the read-only LuCI DSA bridge-VLAN or legacy swconfig view with port and network relationships.",
    inputSchema: z.object({
      device: z.string().regex(DEVICE_NAME).optional(),
      offset: z.number().int().min(0).default(0),
      limit: z.number().int().min(1).max(200).default(100),
    }),
  }, async (filters) => {
    const [networkConfig, devices] = await Promise.all([
      client.call("uci", "get", { config: "network" }),
      client.optionalCall("luci-rpc", "getNetworkDevices"),
    ]);
    const states = devices.supported
      ? (devices.value?.devices ?? devices.value?.result ?? devices.value ?? {})
      : {};
    return buildVlanConfig(requireUciPayload(networkConfig, "network"), states, filters);
  });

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

  register(server, "router_dhcp_config", {
    description: "Get LuCI DHCP pools, static leases, dnsmasq/odhcpd instances, host hints, and interface context without changing leases.",
    inputSchema: z.object({
      interface: z.string().regex(DEVICE_NAME).optional(),
      offset: z.number().int().min(0).default(0),
      limit: z.number().int().min(1).max(200).default(100),
    }),
  }, async (filters) => {
    const [dhcpConfig, hints, duids, interfaces] = await Promise.all([
      client.call("uci", "get", { config: "dhcp" }),
      client.optionalCall("luci-rpc", "getHostHints"),
      client.optionalCall("luci-rpc", "getDUIDHints"),
      client.call("network.interface", "dump"),
    ]);
    return buildDhcpConfig(
      requireUciPayload(dhcpConfig, "dhcp"),
      hints.supported ? hints.value : {},
      duids.supported ? duids.value : {},
      interfaces,
      filters,
    );
  });

  register(server, "router_dns_config", {
    description: "Get the LuCI DNS configuration including dnsmasq policy, upstream servers, overrides, and DNS record sections.",
    inputSchema: z.object({
      query: z.string().max(120).optional(),
      offset: z.number().int().min(0).default(0),
      limit: z.number().int().min(1).max(200).default(100),
    }),
  }, async (filters) => buildDnsConfig(requireUciPayload(await client.call("uci", "get", { config: "dhcp" }), "dhcp"), filters));

  register(server, "router_known_hosts", {
    description: "Get LuCI host hints that correlate hostnames, IP addresses, and MAC addresses.",
    inputSchema: z.object({}),
  }, async () => client.call("luci-rpc", "getHostHints"));

  register(server, "router_wifi_overview", {
    description: "Get configured wireless radios and networks without returning UCI secrets.",
    inputSchema: z.object({}),
  }, async () => client.call("luci-rpc", "getWirelessDevices"));

  register(server, "router_wifi_details", {
    description: "Get the LuCI wireless status view including radio details, frequencies, and associated clients.",
    inputSchema: z.object({
      device: z.string().regex(DEVICE_NAME).optional().describe("Optional wireless interface, for example phy1-ap0"),
    }),
  }, async ({ device }) => {
    const [overview, discovered] = await Promise.all([
      client.call("luci-rpc", "getWirelessDevices"),
      device ? Promise.resolve(null) : client.call("iwinfo", "devices"),
    ]);
    const devices = device ? [device] : iwinfoDevices(discovered);
    const details = await Promise.all(devices.map(async (name) => {
      const [info, frequencies, associations] = await Promise.all([
        client.optionalCall("iwinfo", "info", { device: name }),
        client.optionalCall("iwinfo", "freqlist", { device: name }),
        client.optionalCall("iwinfo", "assoclist", { device: name }),
      ]);
      return { device: name, info, frequencies, associations };
    }));
    return buildWifiDetails(overview, details);
  });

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

  register(server, "router_firewall_config", {
    description: "Get the semantic LuCI firewall configuration with defaults, zones, forwardings, rules, redirects, NAT, ipsets, and includes.",
    inputSchema: z.object({
      kind: z.enum(["defaults", "zone", "forwarding", "rule", "redirect", "nat", "ipset", "include"]).optional(),
      zone: z.string().regex(DEVICE_NAME).optional(),
      offset: z.number().int().min(0).default(0),
      limit: z.number().int().min(1).max(200).default(100),
    }),
  }, async (filters) => {
    const [firewallConfig, networkConfig] = await Promise.all([
      client.call("uci", "get", { config: "firewall" }),
      client.call("uci", "get", { config: "network" }),
    ]);
    return buildFirewallConfig(
      requireUciPayload(firewallConfig, "firewall"),
      requireUciPayload(networkConfig, "network"),
      filters,
    );
  });

  register(server, "router_nftables_rules", {
    description: "Get a filtered, paginated read-only view of the active nftables rules, sets, maps, and counters.",
    inputSchema: z.object({
      family: z.string().max(16).optional(),
      table: z.string().regex(DEVICE_NAME).optional(),
      chain: z.string().regex(DEVICE_NAME).optional(),
      offset: z.number().int().min(0).default(0),
      limit: z.number().int().min(1).max(200).default(100),
    }),
  }, async (filters) => {
    const runtime = await client.call("file", "exec", { command: "/usr/sbin/nft", params: ["--terse", "--json", "list", "ruleset"] });
    return filterNftables(runtime.stdout, filters);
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

  register(server, "router_package_catalog", {
    description: "Browse the installed and available package catalog shown by LuCI without updating, installing, or removing packages.",
    inputSchema: z.object({
      scope: z.enum(["installed", "available", "all"]).default("installed"),
      query: z.string().max(80).optional(),
      offset: z.number().int().min(0).default(0),
      limit: z.number().int().min(1).max(200).default(100),
    }),
  }, async (input) => {
    const executable = await findExecutable(client, ["/usr/libexec/package-manager-call"]);
    if (!executable) return { supported: false, reason: "LuCI package manager helper is unavailable" };
    const installed = input.scope === "available"
      ? ""
      : await client.call("file", "exec", { command: executable, params: ["list-installed"] }, { timeoutMs: 30_000 });
    const available = input.scope === "installed"
      ? ""
      : await client.call("file", "exec", { command: executable, params: ["list-available"] }, { timeoutMs: 30_000 });
    return { supported: true, ...buildPackageCatalog(installed?.stdout ?? installed, available?.stdout ?? available, input) };
  });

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

  register(server, "router_system_settings", {
    description: "Get the read-only LuCI System settings for hostname, timezone, NTP, logging, and time-service state.",
    inputSchema: z.object({}),
  }, async () => {
    const [systemConfig, timezones, timeService] = await Promise.all([
      client.call("uci", "get", { config: "system" }),
      client.optionalCall("luci", "getTimezones"),
      client.optionalCall("service", "list", { name: "sysntpd" }),
    ]);
    return buildSystemSettings(
      requireUciPayload(systemConfig, "system"),
      timezones.supported ? timezones.value : { supported: false, reason: timezones.reason },
      timeService.supported ? timeService.value : { supported: false, reason: timeService.reason },
    );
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

  register(server, "router_network_consistency", {
    description: "Compare read-only network, DHCP, firewall, interface, and device state for configuration consistency findings.",
    inputSchema: z.object({}),
  }, async () => {
    const [networkConfig, dhcpConfig, firewallConfig, interfaces, devices] = await Promise.all([
      client.call("uci", "get", { config: "network" }),
      client.call("uci", "get", { config: "dhcp" }),
      client.call("uci", "get", { config: "firewall" }),
      client.call("network.interface", "dump"),
      client.optionalCall("luci-rpc", "getNetworkDevices"),
    ]);
    const states = devices.supported
      ? (devices.value?.devices ?? devices.value?.result ?? devices.value ?? {})
      : {};
    return analyzeNetworkConsistency(
      requireUciPayload(networkConfig, "network"),
      requireUciPayload(dhcpConfig, "dhcp"),
      requireUciPayload(firewallConfig, "firewall"),
      interfaces,
      states,
    );
  });

  register(server, "router_run_diagnostic", {
    description: "Run the fixed, non-configuring Ping, Traceroute, or DNS command used by the LuCI diagnostics page.",
    inputSchema: z.object({
      operation: z.enum(["ping", "traceroute", "dns"]),
      family: z.union([z.literal(4), z.literal(6)]).default(4),
      target: z.string().min(1).max(253),
    }),
    annotations: { ...READ_ONLY_ANNOTATIONS, openWorldHint: true },
  }, async (input) => {
    const command = diagnosticCommand(input);
    const executable = await findExecutable(client, command.candidates);
    if (!executable) return { supported: false, reason: `${input.operation} is unavailable on this router` };
    const result = await client.call("file", "exec", { command: executable, params: command.params }, { timeoutMs: 30_000 });
    return {
      supported: true,
      operation: input.operation,
      family: input.operation === "dns" ? null : input.family,
      target: input.target,
      exit_code: result.code ?? result.exitcode ?? 0,
      stdout: tailLines(result.stdout, 500),
      stderr: tailLines(result.stderr, 200),
    };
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
  const { annotations, ...toolConfig } = config;
  server.registerTool(
    name,
    { ...toolConfig, annotations: annotations ?? READ_ONLY_ANNOTATIONS },
    async (args) => {
      try {
        return buildToolResult(await handler(args));
      } catch (error) {
        return {
          isError: true,
          content: [{ type: "text", text: safeErrorMessage(error) }],
        };
      }
    },
  );
}

export function buildToolResult(rawValue, maxBytes = 256 * 1024) {
  const value = sanitizeForModel(rawValue);
  const text = JSON.stringify(value, null, 2);
  if (Buffer.byteLength(text, "utf8") > maxBytes) {
    const bounded = {
      error: "MCP result exceeds the response limit; use a narrower filter or smaller page",
      max_bytes: maxBytes,
      actual_bytes: Buffer.byteLength(text, "utf8"),
    };
    return {
      isError: true,
      content: [{ type: "text", text: JSON.stringify(bounded, null, 2) }],
      structuredContent: bounded,
    };
  }
  return {
    content: [{ type: "text", text }],
    structuredContent: value && typeof value === "object" && !Array.isArray(value) ? value : { result: value },
  };
}

async function findExecutable(client, candidates) {
  for (const path of candidates) {
    const result = await client.optionalCall("file", "stat", { path });
    if (result.supported && result.value && result.value.type !== "directory") return path;
  }
  return null;
}

export function coverageForCapabilities(capabilities) {
  const source = capabilities?.result ?? capabilities ?? {};
  const objectNames = Object.keys(source);
  const supports = (signature) => {
    const normalized = signature.replace(/\(.+\)$/, "");
    if (normalized.endsWith(".*")) return objectNames.some((name) => name === normalized.slice(0, -2) || name.startsWith(`${normalized.slice(0, -2)}.`));
    const object = objectNames.sort((a, b) => b.length - a.length).find((name) => normalized === name || normalized.startsWith(`${name}.`));
    if (!object) return false;
    const method = normalized.slice(object.length + 1);
    return !method || Object.hasOwn(source[object] ?? {}, method);
  };
  return LUCI_PAGE_COVERAGE.map((page) => {
    const missing = page.interfaces.filter((signature) => !supports(signature));
    return {
      ...page,
      status: missing.length === 0 ? "supported" : missing.length === page.interfaces.length ? "unsupported" : "partial",
      missing,
    };
  });
}

export function requireUciPayload(payload, config) {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)
      || !payload.values || typeof payload.values !== "object" || Array.isArray(payload.values)) {
    throw new Error(`uci.get(${config}) returned malformed data`);
  }
  return payload;
}

function safeErrorMessage(error) {
  const message = error instanceof Error ? error.message : String(error);
  return message.replace(/[a-f0-9]{32}/gi, "[REDACTED_SESSION]");
}

function parseBoundedInteger(value, fallback, min, max) {
  const number = Number(value ?? fallback);
  return Number.isInteger(number) && number >= min && number <= max ? number : fallback;
}

