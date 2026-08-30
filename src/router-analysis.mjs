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
