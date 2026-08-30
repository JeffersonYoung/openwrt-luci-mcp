const WAN_NAMES = /^(wan|wan6|wwan|cellular|lte|modem)/i;

export function extractRoutes(dump) {
  const routes = [];
  for (const iface of dump?.interface ?? []) {
    for (const route of iface.route ?? []) {
      routes.push({ interface: iface.interface, family: route.target?.includes(":") ? 6 : 4, ...route });
    }
    for (const route of iface["route6"] ?? []) {
      routes.push({ interface: iface.interface, family: 6, ...route });
    }
  }
  return routes;
}

export function parseNeighborOutput(stdout, family) {
  return String(stdout ?? "").split(/\r?\n/).filter(Boolean).map((line) => {
    const parts = line.trim().split(/\s+/);
    const result = { family, address: parts[0] };
    for (let i = 1; i < parts.length; i += 1) {
      if (parts[i] === "dev") result.device = parts[++i];
      else if (parts[i] === "lladdr") result.mac = parts[++i];
      else if (/^(INCOMPLETE|REACHABLE|STALE|DELAY|PROBE|FAILED|NOARP|PERMANENT)$/i.test(parts[i])) {
        result.state = parts[i].toUpperCase();
      }
    }
    return result;
  });
}

export function tailLines(value, limit) {
  if (Array.isArray(value)) return value.slice(-limit);
  const lines = String(value ?? "").split(/\r?\n/).filter(Boolean);
  return lines.slice(-limit);
}

export function paginate(items, offset = 0, limit = 100) {
  const safeItems = Array.isArray(items) ? items : [];
  const start = Math.max(0, offset);
  const size = Math.max(1, limit);
  return {
    items: safeItems.slice(start, start + size),
    offset: start,
    limit: size,
    total: safeItems.length,
    has_more: start + size < safeItems.length,
    next_offset: start + size < safeItems.length ? start + size : null,
  };
}

export function uciSections(payload, type) {
  return Object.values(payload?.values ?? {}).filter((section) => !type || section?.[".type"] === type);
}

function asList(value) {
  if (value == null || value === "") return [];
  return Array.isArray(value) ? value : [value];
}

function sectionRecord(section) {
  const options = Object.fromEntries(Object.entries(section ?? {}).filter(([key]) => !key.startsWith(".")));
  return {
    section: section?.[".name"] ?? null,
    uci_type: section?.[".type"] ?? null,
    anonymous: section?.[".anonymous"] === true,
    ...options,
  };
}

function allSections(payload) {
  return Object.entries(payload?.values ?? {}).map(([name, section]) => sectionRecord({ ".name": name, ...section }));
}

function parseRtTables(value) {
  const text = String(value?.data ?? value?.stdout ?? value ?? "");
  return text.split(/\r?\n/).map((line) => line.replace(/#.*/, "").trim().match(/^(\d+)\s+(\S+)$/))
    .filter(Boolean).map((match) => ({ id: Number(match[1]), name: match[2] }));
}

export function buildRoutingConfig(networkConfig, interfaceDump = {}, rtTablesValue = "", filters = {}) {
  const interfaces = new Map((interfaceDump?.interface ?? []).map((item) => [item.interface, item]));
  const entries = allSections(networkConfig).filter((section) => ["route", "route6", "rule", "rule6"].includes(section.uci_type)).map((section) => {
    const family = section.uci_type.endsWith("6") ? 6 : 4;
    const kind = section.uci_type.startsWith("rule") ? "rule" : "route";
    const runtime = section.interface ? interfaces.get(section.interface) : null;
    return {
      kind,
      family,
      ...section,
      device: runtime?.l3_device ?? runtime?.device ?? null,
      interface_up: runtime?.up ?? null,
      target: section.target ?? section.dest ?? null,
      source: section.source ?? section.src ?? null,
      gateway: section.gateway ?? section.nexthop ?? null,
      table: section.table ?? (kind === "rule" ? section.lookup : null) ?? "main",
      metric: section.metric == null ? null : Number(section.metric),
      mtu: section.mtu == null ? null : Number(section.mtu),
      route_type: kind === "route" ? (section.type ?? "unicast") : null,
    };
  }).filter((entry) => (!filters.family || entry.family === filters.family)
    && (!filters.table || String(entry.table) === String(filters.table)));
  return { supported: true, tables: parseRtTables(rtTablesValue), ...paginate(entries, filters.offset, filters.limit) };
}

function hintValues(value) {
  return value?.results ?? value?.result ?? value ?? {};
}

export function buildDhcpConfig(dhcpConfig, hostHints = {}, duidHints = {}, interfaceDump = {}, filters = {}) {
  const sections = allSections(dhcpConfig);
  const interfaces = new Map((interfaceDump?.interface ?? []).map((item) => [item.interface, item]));
  const hints = hintValues(hostHints);
  const duids = hintValues(duidHints);
  const services = {
    dnsmasq: sections.filter((item) => item.uci_type === "dnsmasq"),
    odhcpd: sections.filter((item) => item.uci_type === "odhcpd"),
  };
  const pools = sections.filter((item) => item.uci_type === "dhcp").map((item) => ({
    kind: "pool",
    ...item,
    runtime: interfaces.get(item.interface) ? {
      up: interfaces.get(item.interface).up,
      device: interfaces.get(item.interface).l3_device ?? interfaces.get(item.interface).device,
      addresses: interfaces.get(item.interface)["ipv4-address"] ?? [],
    } : null,
  }));
  const staticLeases = sections.filter((item) => item.uci_type === "host").map((item) => {
    const macs = asList(item.mac).map((mac) => String(mac).toUpperCase());
    const hint = macs.map((mac) => hints?.[mac] ?? hints?.[mac.toLowerCase()]).find(Boolean) ?? null;
    const duid = item.duid ? (duids?.[item.duid] ?? duids?.[String(item.duid).toLowerCase()] ?? null) : null;
    return { kind: "static_lease", ...item, host_hint: hint, duid_hint: duid };
  });
  let items = [...pools, ...staticLeases];
  if (filters.interface) items = items.filter((item) => item.kind === "static_lease" || item.interface === filters.interface);
  return { supported: true, services, ...paginate(items, filters.offset, filters.limit) };
}

const DNS_SECTION_TYPES = new Set(["domain", "cname", "mxhost", "srvhost", "dnsrr", "ipset"]);

export function buildDnsConfig(dhcpConfig, filters = {}) {
  const sections = allSections(dhcpConfig);
  const instances = sections.filter((item) => item.uci_type === "dnsmasq").map((item) => ({
    ...item,
    upstream_servers: asList(item.server),
    address_overrides: asList(item.address),
    rebind_domains: asList(item.rebind_domain),
  }));
  const entries = [];
  for (const instance of instances) {
    for (const value of instance.upstream_servers) entries.push({ kind: "upstream", instance: instance.section, value });
    for (const value of instance.address_overrides) entries.push({ kind: "address", instance: instance.section, value });
  }
  for (const section of sections.filter((item) => DNS_SECTION_TYPES.has(item.uci_type))) {
    entries.push({ kind: section.uci_type, ...section });
  }
  const needle = filters.query?.toLowerCase();
  const filtered = entries.filter((entry) => !needle || JSON.stringify(entry).toLowerCase().includes(needle));
  return { supported: true, instances, ...paginate(filtered, filters.offset, filters.limit) };
}

export function buildFirewallConfig(firewallConfig, networkConfig = {}, filters = {}) {
  const networkSections = allSections(networkConfig);
  const interfaceDevices = new Map(networkSections.filter((item) => item.uci_type === "interface")
    .map((item) => [item.section, item.device ?? item.ifname ?? null]));
  const allowedKinds = new Set(["defaults", "zone", "forwarding", "rule", "redirect", "nat", "ipset", "include"]);
  let entries = allSections(firewallConfig).filter((item) => allowedKinds.has(item.uci_type)).map((item) => {
    if (item.uci_type !== "zone") return item;
    const networks = asList(item.network);
    return { ...item, networks, devices: [...new Set(networks.map((name) => interfaceDevices.get(name)).filter(Boolean))] };
  });
  if (filters.kind) entries = entries.filter((item) => item.uci_type === filters.kind);
  if (filters.zone) entries = entries.filter((item) => item.name === filters.zone || item.src === filters.zone
    || item.dest === filters.zone || item.networks?.includes(filters.zone));
  return { supported: true, ...paginate(entries, filters.offset, filters.limit) };
}

function parseVlanPort(value) {
  const text = String(value);
  const [name, flags = ""] = text.split(":", 2);
  return {
    name,
    tagged: flags.includes("t"),
    untagged: !flags.includes("t") || flags.includes("u"),
    pvid: flags.includes("*") || flags.includes("u"),
    flags,
  };
}

export function buildVlanConfig(networkConfig, deviceStates = {}, filters = {}) {
  const sections = allSections(networkConfig);
  const bridgeDevices = new Map(sections.filter((item) => item.uci_type === "device" && item.type === "bridge" && item.name)
    .map((item) => [item.name, item]));
  const interfaces = sections.filter((item) => item.uci_type === "interface");
  const dsaSections = sections.filter((item) => item.uci_type === "bridge-vlan");
  const legacySections = sections.filter((item) => item.uci_type === "switch_vlan");
  const hasDsa = dsaSections.length > 0 || sections.some((item) => item.uci_type === "device" && item.type === "bridge" && item.vlan_filtering === "1");
  const hasLegacy = legacySections.length > 0 || sections.some((item) => item.uci_type === "switch");
  if (!hasDsa && !hasLegacy) return { supported: false, reason: "no DSA bridge-vlan or swconfig configuration is present" };

  const dsa = dsaSections.map((item) => {
    const ports = asList(item.ports).map(parseVlanPort).map((port) => ({ ...port, status: deviceStates?.[port.name] ?? null }));
    const vlanDevice = `${item.device}.${item.vlan}`;
    const networks = interfaces.filter((iface) => [iface.device, iface.ifname].includes(vlanDevice)).map((iface) => iface.section);
    return { backend: "dsa", ...item, bridge: item.device, vlan_id: Number(item.vlan), ports, networks, bridge_config: bridgeDevices.get(item.device) ?? null };
  });
  const legacy = legacySections.map((item) => ({
    backend: "swconfig",
    ...item,
    switch: item.device,
    vlan_id: Number(item.vid ?? item.vlan),
    ports: asList(item.ports).flatMap((value) => String(value).split(/\s+/).filter(Boolean))
      .map((value) => ({ raw: value, ...parseVlanPort(String(value).replace(/t$/, ":t")) })),
  }));
  let entries = [...dsa, ...legacy];
  if (filters.device) entries = entries.filter((item) => item.bridge === filters.device || item.switch === filters.device);
  return { supported: true, backends: { dsa: hasDsa, swconfig: hasLegacy }, ...paginate(entries, filters.offset, filters.limit) };
}

export function buildSystemSettings(systemConfig, timezones = {}, timeService = {}) {
  const sections = allSections(systemConfig);
  const system = sections.find((item) => item.uci_type === "system") ?? null;
  const timeservers = sections.filter((item) => item.uci_type === "timeserver");
  return {
    supported: true,
    hostname: system?.hostname ?? null,
    timezone: system?.timezone ?? null,
    zonename: system?.zonename ?? null,
    log: system ? {
      size_kib: system.log_size == null ? null : Number(system.log_size),
      buffer_size_kib: system.log_buffer_size == null ? null : Number(system.log_buffer_size),
      remote_host: system.log_ip ?? null,
      remote_port: system.log_port == null ? null : Number(system.log_port),
      protocol: system.log_proto ?? null,
      remote_enabled: system.log_remote ?? null,
    } : null,
    ntp: timeservers.map((item) => ({ ...item, servers: asList(item.server) })),
    available_timezones: timezones?.results ?? timezones?.result ?? timezones,
    time_service: timeService,
  };
}

function ipv4Number(value) {
  const parts = String(value ?? "").split(".").map(Number);
  if (parts.length !== 4 || parts.some((part) => !Number.isInteger(part) || part < 0 || part > 255)) return null;
  return (((parts[0] * 256 + parts[1]) * 256 + parts[2]) * 256 + parts[3]) >>> 0;
}

function maskBits(mask) {
  if (/^\d+$/.test(String(mask ?? ""))) return Number(mask);
  const value = ipv4Number(mask);
  if (value == null) return null;
  return value.toString(2).padStart(32, "0").replace(/0+$/, "").length;
}

export function analyzeNetworkConsistency(networkConfig, dhcpConfig, firewallConfig, interfaceDump = {}, deviceStates = {}) {
  const network = allSections(networkConfig);
  const dhcp = allSections(dhcpConfig);
  const firewall = allSections(firewallConfig);
  const interfaces = network.filter((item) => item.uci_type === "interface");
  const interfaceNames = new Set(interfaces.map((item) => item.section));
  const runtimeInterfaces = new Map((interfaceDump?.interface ?? []).map((item) => [item.interface, item]));
  const findings = [];

  for (const iface of interfaces) {
    const device = iface.device ?? iface.ifname;
    if (device && !deviceStates?.[device] && !runtimeInterfaces.get(iface.section)?.device && !runtimeInterfaces.get(iface.section)?.l3_device) {
      findings.push({ severity: "warning", code: "missing_device", interface: iface.section, device });
    }
  }
  for (const route of network.filter((item) => ["route", "route6", "rule", "rule6"].includes(item.uci_type))) {
    if (route.interface && !interfaceNames.has(route.interface)) findings.push({ severity: "warning", code: "unknown_route_interface", section: route.section, interface: route.interface });
    else if (route.interface && runtimeInterfaces.has(route.interface) && !runtimeInterfaces.get(route.interface).up) {
      findings.push({ severity: "info", code: "route_interface_down", section: route.section, interface: route.interface });
    } else if (route.interface && route.uci_type.startsWith("route") && runtimeInterfaces.get(route.interface)?.up) {
      const runtime = runtimeInterfaces.get(route.interface);
      const activeRoutes = [...(runtime.route ?? []), ...(runtime.route6 ?? [])];
      const target = route.target ?? route.dest;
      const gateway = route.gateway ?? route.nexthop;
      const active = activeRoutes.some((candidate) => {
        const targetMatches = candidate.target === target
          || (["default", "0.0.0.0", "::"].includes(String(target)) && (candidate.mask === 0 || ["default", "0.0.0.0", "::"].includes(String(candidate.target))));
        const gatewayMatches = !gateway || candidate.nexthop === gateway || candidate.gateway === gateway;
        return targetMatches && gatewayMatches;
      });
      if (!active) findings.push({ severity: "warning", code: "configured_route_inactive", section: route.section, interface: route.interface });
    }
  }

  const zones = firewall.filter((item) => item.uci_type === "zone");
  const zoneNames = new Set(zones.map((item) => item.name));
  const zonedNetworks = new Set(zones.flatMap((item) => asList(item.network)));
  for (const zone of zones) {
    const networks = asList(zone.network);
    if (!networks.length && !asList(zone.device).length) findings.push({ severity: "warning", code: "empty_firewall_zone", zone: zone.name });
    for (const name of networks) if (!interfaceNames.has(name)) findings.push({ severity: "warning", code: "unknown_zone_network", zone: zone.name, network: name });
  }
  for (const forwarding of firewall.filter((item) => item.uci_type === "forwarding")) {
    for (const side of ["src", "dest"]) if (forwarding[side] && !zoneNames.has(forwarding[side])) {
      findings.push({ severity: "warning", code: "unknown_forwarding_zone", section: forwarding.section, side, zone: forwarding[side] });
    }
  }
  for (const iface of interfaces.filter((item) => item.section !== "loopback" && !zonedNetworks.has(item.section))) {
    findings.push({ severity: "info", code: "network_without_zone", interface: iface.section });
  }

  const bridges = new Map(network.filter((item) => item.uci_type === "device" && item.type === "bridge" && item.name)
    .map((item) => [item.name, new Set(asList(item.ports).map((port) => String(port).replace(/:[ut*]+$/, "")))]));
  for (const vlan of network.filter((item) => item.uci_type === "bridge-vlan")) {
    const allowed = bridges.get(vlan.device);
    if (!allowed) continue;
    for (const port of asList(vlan.ports).map(parseVlanPort)) if (!allowed.has(port.name)) {
      findings.push({ severity: "warning", code: "invalid_vlan_port", section: vlan.section, bridge: vlan.device, port: port.name });
    }
  }

  const interfaceRanges = new Map();
  for (const iface of interfaces) {
    const address = ipv4Number(iface.ipaddr);
    const bits = maskBits(iface.netmask);
    if (address == null || bits == null || bits < 0 || bits > 32) continue;
    const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
    interfaceRanges.set(iface.section, { base: address & mask });
  }
  const pools = dhcp.filter((item) => item.uci_type === "dhcp" && item.ignore !== "1").map((item) => {
    const range = interfaceRanges.get(item.interface);
    const start = Number(item.start);
    const limit = Number(item.limit);
    if (!range || !Number.isFinite(start) || !Number.isFinite(limit) || limit <= 0) return null;
    return { section: item.section, interface: item.interface, start: range.base + start, end: range.base + start + limit - 1 };
  }).filter(Boolean);
  for (let i = 0; i < pools.length; i += 1) for (let j = i + 1; j < pools.length; j += 1) {
    if (Math.max(pools[i].start, pools[j].start) <= Math.min(pools[i].end, pools[j].end)) {
      findings.push({ severity: "warning", code: "overlapping_dhcp_pools", pools: [pools[i].section, pools[j].section] });
    }
  }
  return {
    healthy: !findings.some((item) => item.severity === "warning"),
    finding_count: findings.length,
    findings,
    checked: ["network", "dhcp", "firewall", "runtime_interfaces", "runtime_devices"],
  };
}

export function summarizeFirewall(payload) {
  const clean = (section) => Object.fromEntries(Object.entries(section ?? {}).filter(([key]) => !key.startsWith(".")));
  return {
    defaults: uciSections(payload, "defaults").map(clean),
    zones: uciSections(payload, "zone").map(clean),
    forwardings: uciSections(payload, "forwarding").map(clean),
    redirects: uciSections(payload, "redirect").map(clean),
    rules: uciSections(payload, "rule").map(clean),
  };
}

export function summarizeNftables(value) {
  let parsed = value;
  if (typeof value === "string") {
    try { parsed = JSON.parse(value); }
    catch { return { available: false, error: "nft returned invalid JSON" }; }
  }
  const entries = parsed?.nftables ?? [];
  const tables = entries.filter((entry) => entry.table).map((entry) => entry.table);
  const chains = entries.filter((entry) => entry.chain).map((entry) => entry.chain);
  return {
    available: true,
    table_count: tables.length,
    chain_count: chains.length,
    rule_count: entries.filter((entry) => entry.rule).length,
    set_count: entries.filter((entry) => entry.set).length,
    tables,
    chains: chains.map(({ family, table, name, hook, policy, type, prio }) => ({ family, table, name, hook, policy, type, prio })),
  };
}

export function filterNftables(value, { family, table, chain, offset = 0, limit = 100 } = {}) {
  let parsed = value;
  if (typeof value === "string") {
    try { parsed = JSON.parse(value); }
    catch { return { supported: false, reason: "nft returned invalid JSON" }; }
  }

  const entries = (parsed?.nftables ?? []).filter((entry) => entry.rule || entry.set || entry.map || entry.flowtable);
  const filtered = entries.filter((entry) => {
    const spec = entry.rule ?? entry.set ?? entry.map ?? entry.flowtable;
    return (!family || spec?.family === family)
      && (!table || spec?.table === table)
      && (!chain || spec?.chain === chain);
  }).map((entry) => {
    const type = entry.rule ? "rule" : entry.set ? "set" : entry.map ? "map" : "flowtable";
    const spec = entry[type];
    return {
      type,
      family: spec?.family,
      table: spec?.table,
      chain: spec?.chain,
      name: spec?.name,
      handle: spec?.handle,
      comment: spec?.comment,
      expression: spec?.expr,
      elements: spec?.elem,
    };
  });

  return { supported: true, ...paginate(filtered, offset, limit) };
}

function normalizePackageEntry(entry) {
  const normalized = {};
  for (const [key, value] of Object.entries(entry ?? {})) {
    normalized[key.toLowerCase().replaceAll("-", "_")] = value;
  }
  if (!normalized.name && normalized.package) normalized.name = normalized.package;
  return normalized;
}

export function parsePackageList(value) {
  const text = String(value?.stdout ?? value ?? "").trim();
  if (!text) return [];

  try {
    const parsed = JSON.parse(text);
    if (Array.isArray(parsed)) return parsed.map(normalizePackageEntry).filter((item) => item.name);
  } catch {
    // OPKG uses RFC822-like paragraphs rather than JSON.
  }

  return text.split(/\r?\n\s*\r?\n/).map((paragraph) => {
    const entry = {};
    let lastKey;
    for (const line of paragraph.split(/\r?\n/)) {
      const match = line.match(/^([\w-]+)\s*:\s*(.*)$/);
      if (match) {
        lastKey = match[1].toLowerCase().replaceAll("-", "_");
        entry[lastKey] = match[2].trim();
      } else if (/^\s+/.test(line) && lastKey) {
        entry[lastKey] = `${entry[lastKey]}\n${line.trim()}`;
      }
    }
    if (!entry.name && entry.package) entry.name = entry.package;
    return entry;
  }).filter((item) => item.name);
}

export function buildPackageCatalog(installedValue, availableValue, { scope = "installed", query, offset = 0, limit = 100 } = {}) {
  const installed = parsePackageList(installedValue);
  const available = parsePackageList(availableValue);
  const installedByName = new Map(installed.map((item) => [item.name, item]));
  const availableByName = new Map(available.map((item) => [item.name, item]));
  const names = scope === "installed"
    ? [...installedByName.keys()]
    : scope === "available"
      ? [...availableByName.keys()]
      : [...new Set([...installedByName.keys(), ...availableByName.keys()])];
  const needle = query?.toLowerCase();
  const entries = names.filter((name) => !needle || name.toLowerCase().includes(needle)).sort().map((name) => ({
    name,
    installed: installedByName.get(name) ?? null,
    available: availableByName.get(name) ?? null,
  }));
  return { scope, ...paginate(entries, offset, limit) };
}

export function buildInterfaceDetails(dump, interfaceName, networkDevices = {}, odhcpStats = {}) {
  const logical = (dump?.interface ?? []).find((item) => item.interface === interfaceName);
  if (!logical) return { supported: false, reason: `interface ${interfaceName} was not found` };
  const deviceName = logical.l3_device ?? logical.device;
  const device = deviceName ? (networkDevices?.[deviceName] ?? networkDevices?.devices?.[deviceName] ?? null) : null;
  return {
    supported: true,
    interface: interfaceName,
    protocol: logical.proto,
    up: logical.up,
    pending: logical.pending,
    available: logical.available,
    uptime: logical.uptime,
    device: deviceName,
    addresses: { ipv4: logical["ipv4-address"] ?? [], ipv6: logical["ipv6-address"] ?? [] },
    delegated_prefixes: logical["ipv6-prefix"] ?? logical["ipv6-prefix-assignment"] ?? [],
    routes: logical.route ?? [],
    dns_servers: logical["dns-server"] ?? [],
    dns_search: logical["dns-search"] ?? [],
    data: logical.data ?? {},
    errors: logical.errors ?? [],
    device_status: device,
    dhcpv6: odhcpStats?.[deviceName] ?? odhcpStats?.[interfaceName] ?? null,
  };
}

function cleanPortName(value) {
  return typeof value === "string" ? value.replace(/:[ut*]+$/, "") : null;
}

export function buildPortStatus({ builtinPorts = [], board = {}, networkConfig = {}, firewallConfig = {}, deviceStates = {} } = {}) {
  const networkSections = Object.values(networkConfig?.values ?? networkConfig ?? {});
  const firewallSections = Object.values(firewallConfig?.values ?? firewallConfig ?? {});
  const bridges = new Map();
  const aliases = new Map();

  for (const section of networkSections) {
    if (section?.[".type"] !== "device") continue;
    if (section.type === "bridge" && section.name) bridges.set(section.name, [].concat(section.ports ?? []).map(cleanPortName).filter(Boolean));
    if (["8021q", "8021ad"].includes(section.type) && section.name && section.ifname) aliases.set(section.name, section.ifname);
  }
  for (const section of networkSections) {
    if (section?.[".type"] !== "bridge-vlan" || !section.device) continue;
    const ports = [].concat(section.ports ?? []).map(cleanPortName).filter(Boolean);
    if (ports.length) bridges.set(`${section.device}.${section.vlan}`, ports);
  }

  const resolvePorts = (name, seen = new Set()) => {
    if (!name || seen.has(name)) return [];
    seen.add(name);
    if (bridges.has(name)) return [...new Set(bridges.get(name).flatMap((item) => resolvePorts(item, seen)))];
    if (aliases.has(name)) return resolvePorts(aliases.get(name), seen);
    const tagged = name.match(/^(.+)\.(\d{1,4})$/);
    if (tagged && bridges.has(name)) return [...new Set(bridges.get(name).flatMap((item) => resolvePorts(item, seen)))];
    return [name];
  };

  const networkByPort = new Map();
  for (const section of networkSections.filter((item) => item?.[".type"] === "interface")) {
    for (const port of resolvePorts(section.device ?? section.ifname)) {
      if (!networkByPort.has(port)) networkByPort.set(port, []);
      networkByPort.get(port).push(section[".name"] ?? section.name);
    }
  }
  const zonesByNetwork = new Map();
  for (const zone of firewallSections.filter((item) => item?.[".type"] === "zone")) {
    for (const network of [].concat(zone.network ?? [])) zonesByNetwork.set(network, zone.name);
  }

  let ports = Array.isArray(builtinPorts) ? builtinPorts.filter((item) => item?.device) : [];
  if (!ports.length) {
    ports = ["lan", "wan"].flatMap((role) => {
      const spec = board?.network?.[role];
      if (!spec) return [];
      return [].concat(spec.ports ?? spec.device ?? []).map((device) => ({ role, device }));
    });
  }

  return ports.map((metadata) => {
    const status = deviceStates?.[metadata.device] ?? {};
    const networks = networkByPort.get(metadata.device) ?? [];
    return {
      device: metadata.device,
      role: metadata.role,
      label: metadata.label,
      carrier: status.carrier,
      speed_mbps: status.speed,
      duplex: status.duplex,
      mtu: status.mtu,
      mac: status.macaddr,
      statistics: status.statistics ?? status.stats ?? {},
      pse: status.pse ?? null,
      networks,
      zones: [...new Set(networks.map((name) => zonesByNetwork.get(name)).filter(Boolean))],
    };
  });
}

export function buildWifiDetails(overview, interfaces) {
  return {
    overview,
    interfaces: interfaces.map(({ device, info, frequencies, associations }) => ({
      device,
      supported: info?.supported !== false,
      info: info?.value ?? info,
      frequencies: frequencies?.supported === false ? frequencies : (frequencies?.value?.results ?? frequencies?.value ?? frequencies?.results ?? frequencies ?? []),
      associations: associations?.supported === false ? associations : (associations?.value?.results ?? associations?.value ?? associations?.results ?? associations ?? []),
    })),
  };
}

export function diagnosticCommand({ operation, family = 4, target }) {
  if (typeof target !== "string" || target.length < 1 || target.length > 253
      || target.startsWith("-") || !/^[A-Za-z0-9._:%-]+$/.test(target)) {
    throw new Error("target must be a hostname or IP address without whitespace, options, or shell metacharacters");
  }
  if (!["ping", "traceroute", "dns"].includes(operation)) throw new Error("unsupported diagnostic operation");
  if (operation !== "dns" && ![4, 6].includes(family)) throw new Error("family must be 4 or 6");
  if (operation === "dns") return { candidates: ["/usr/bin/nslookup"], params: [target] };
  if (operation === "ping" && family === 4) return { candidates: ["/bin/ping", "/usr/bin/ping"], params: ["-4", "-c", "5", "-W", "1", target] };
  if (operation === "ping") return { candidates: ["/bin/ping6", "/usr/bin/ping6"], params: ["-6", "-c", "5", target] };
  if (family === 4) return { candidates: ["/bin/traceroute", "/usr/bin/traceroute"], params: ["-4", "-q", "1", "-w", "1", "-n", "-m", "20", target] };
  return { candidates: ["/bin/traceroute6", "/usr/bin/traceroute6"], params: ["-q", "1", "-w", "2", "-n", target] };
}

export function filterPackages(payload, query, limit) {
  const source = payload?.packages ?? payload;
  const entries = Array.isArray(source)
    ? source.map((item) => [item.name ?? item.package ?? "", item])
    : Object.entries(source ?? {});
  const needle = query?.toLowerCase();
  return entries
    .filter(([name]) => !needle || name.toLowerCase().includes(needle))
    .slice(0, limit)
    .map(([name, details]) => typeof details === "string" ? { name, version: details } : { name, ...details });
}

export function wirelessInterfaces(value) {
  const names = new Set();
  const visit = (node) => {
    if (Array.isArray(node)) return node.forEach(visit);
    if (!node || typeof node !== "object") return;
    for (const [key, child] of Object.entries(node)) {
      if (["ifname", "device", "network"].includes(key) && typeof child === "string" && /^[A-Za-z0-9_.:@-]+$/.test(child)) {
        if (/^(phy\d+-|wlan\d|wl\d)/.test(child)) names.add(child);
      }
      visit(child);
    }
  };
  visit(value);
  return [...names];
}

export function iwinfoDevices(value) {
  const source = value?.devices ?? value?.results ?? value;
  if (Array.isArray(source)) return source.filter((item) => typeof item === "string" && /^[A-Za-z0-9_.:@-]+$/.test(item));
  return Object.keys(source ?? {}).filter((item) => /^[A-Za-z0-9_.:@-]+$/.test(item));
}

export function buildClientSummary(leases, hints, associations) {
  const clients = new Map();
  const ensure = (mac) => {
    const key = String(mac ?? "unknown").toUpperCase();
    if (!clients.has(key)) clients.set(key, { mac: key });
    return clients.get(key);
  };

  const leaseLists = [leases?.dhcp_leases, leases?.dhcp6_leases, leases?.leases, leases?.result].filter(Array.isArray);
  for (const list of leaseLists) {
    for (const lease of list) Object.assign(ensure(lease.macaddr ?? lease.mac), {
      hostname: lease.hostname,
      ipv4: lease.ipaddr ?? lease.ip,
      ipv6: lease.ip6addrs ?? lease.ipv6,
      lease_expires: lease.expires,
    });
  }

  for (const [key, hint] of Object.entries(hints ?? {})) {
    if (!hint || typeof hint !== "object") continue;
    Object.assign(ensure(hint.mac ?? hint.macaddr ?? key), {
      hostname: hint.name ?? hint.hostname,
      ipv4: hint.ipaddrs ?? hint.ipv4,
      ipv6: hint.ip6addrs ?? hint.ipv6,
    });
  }

  for (const { interface: iface, data } of associations) {
    const list = Array.isArray(data?.results) ? data.results : Array.isArray(data) ? data : Object.values(data ?? {});
    for (const station of list) {
      const client = ensure(station.mac ?? station.macaddr);
      client.wifi = { interface: iface, signal: station.signal, noise: station.noise, rx: station.rx, tx: station.tx };
    }
  }
  return [...clients.values()].filter((client) => client.mac !== "UNKNOWN");
}

export function passiveDiagnostics(dump, info, wifi) {
  const interfaces = dump?.interface ?? [];
  const wan = interfaces.filter((iface) => WAN_NAMES.test(iface.interface ?? ""));
  const findings = [];
  if (!wan.some((iface) => iface.up)) findings.push({ severity: "critical", code: "wan_down", message: "No WAN interface is up." });
  if (!wan.some((iface) => (iface["ipv4-address"]?.length ?? 0) + (iface["ipv6-address"]?.length ?? 0) > 0)) {
    findings.push({ severity: "critical", code: "wan_no_address", message: "WAN has no IPv4 or IPv6 address." });
  }
  if (!wan.some((iface) => (iface["dns-server"]?.length ?? 0) > 0)) findings.push({ severity: "warning", code: "no_dns", message: "No DNS server is reported by WAN." });
  if (!extractRoutes(dump).some((route) => route.target === "0.0.0.0" || route.target === "::" || route.mask === 0)) {
    findings.push({ severity: "warning", code: "no_default_route", message: "No default route was found in the interface dump." });
  }
  if ((info?.uptime ?? 0) < 300) findings.push({ severity: "info", code: "recent_restart", message: "Router uptime is under five minutes." });
  if (!wirelessInterfaces(wifi).length) findings.push({ severity: "warning", code: "no_wifi_interface", message: "No active wireless interface was discovered." });
  return { healthy: !findings.some((item) => item.severity === "critical"), findings, wan };
}

export function securityAudit(firewallPayload, uhttpdPayload, dropbearPayload) {
  const firewall = summarizeFirewall(firewallPayload);
  const findings = [];
  const wanZones = firewall.zones.filter((zone) => WAN_NAMES.test(zone.name ?? "") || [].concat(zone.network ?? []).some((name) => WAN_NAMES.test(name)));
  for (const zone of wanZones) {
    if (String(zone.input).toUpperCase() === "ACCEPT") findings.push({ severity: "critical", code: "wan_input_accept", zone: zone.name });
  }
  for (const redirect of firewall.redirects) {
    if (["22", "80", "443"].includes(String(redirect.dest_port)) && redirect.enabled !== "0") {
      findings.push({ severity: "warning", code: "management_port_forward", name: redirect.name, port: redirect.dest_port });
    }
  }
  const httpSections = uciSections(uhttpdPayload, "uhttpd");
  if (httpSections.some((section) => (section.listen_http?.length ?? 0) > 0 && !(section.listen_https?.length ?? 0))) {
    findings.push({ severity: "warning", code: "http_without_https" });
  }
  const sshSections = uciSections(dropbearPayload, "dropbear");
  if (sshSections.some((section) => section.PasswordAuth !== "off" && section.PasswordAuth !== "0")) {
    findings.push({ severity: "info", code: "ssh_password_auth_enabled" });
  }
  return { findings, checked: ["firewall", "uhttpd", "dropbear"] };
}

