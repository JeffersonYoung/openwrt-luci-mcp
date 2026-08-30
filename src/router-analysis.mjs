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
