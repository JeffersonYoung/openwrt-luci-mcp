# OpenWrt LuCI HTTP MCP Demo

一个只读 MCP Demo，通过 LuCI 的 `POST /ubus/` JSON-RPC 接口读取 OpenWrt 状态，不使用 SSH。

当前版本：`0.2.0`。第一阶段只读扩展已在 OpenWrt 25.12 系列的标准 LuCI/rpcd 环境上核验。

## 安全范围

- 使用现有 LuCI `root` 登录，不创建新账户。
- 密码只从环境变量读取，不写入源码或日志。
- 不注册任意 ubus 调用、任意 shell、重启、固件升级或 UCI 写入工具。
- 邻居表和内核日志只允许执行代码中写死的只读命令，调用者不能提供命令或参数。
- 返回给模型前，会按字段名隐藏常见密码、令牌和私钥字段。
- 单次 LuCI 响应限制为 2 MiB，单个 MCP 结果限制为 256 KiB。

这只是 Demo。root 密码通过普通 HTTP 发送时没有传输加密，只应在可信 LAN 中临时测试。长期使用应开启 LuCI HTTPS，并改为受限 rpcd 账户。

## 环境要求

- Node.js 20 或更高版本
- OpenWrt/LuCI 可通过局域网访问
- `uhttpd-mod-ubus` 与 `rpcd` 正常工作

## 安装

```powershell
cd C:\absolute\path\to\openwrt-luci-mcp-demo
npm install
```

不要复制 `.env.example` 后把真实密码提交到 Git。推荐直接在 MCP 客户端的进程环境中设置变量：

```text
OPENWRT_URL=http://router.example.invalid
OPENWRT_USERNAME=root
OPENWRT_PASSWORD=<LuCI root 密码>
OPENWRT_ALLOW_INSECURE_HTTP=1
```

`OPENWRT_ALLOW_INSECURE_HTTP=1` 是显式风险确认。若 LuCI 已启用 HTTPS，请使用 `https://...` 并删除该变量。

## 运行

```powershell
npm start
```

stdio 是 MCP 协议通道；程序日志只写入 stderr。通常由 MCP 客户端启动本程序，而不是手动交互。

参考 [`mcp-config.example.json`](./mcp-config.example.json) 配置客户端，并把其中的 Node 与 `src/index.mjs` 路径改为绝对路径。

## 工具

- `router_capabilities`
- `router_system_info`
- `router_interfaces`
- `router_network_device`
- `router_dhcp_leases`
- `router_known_hosts`
- `router_wifi_overview`
- `router_wifi_clients`
- `router_services`
- `router_processes`
- `router_realtime_stats`
- `router_routes`
- `router_neighbors`
- `router_firewall_status`
- `router_wifi_scan`
- `router_logs`
- `router_connections`
- `router_storage`
- `router_packages`
- `router_time_status`
- `router_network_diagnostics`
- `router_security_audit`
- `router_client_summary`

第一阶段新增工具覆盖：完整 IPv4/IPv6 路由与策略规则、ARP/NDP 邻居、UCI 防火墙摘要和 nftables 运行时统计、周边 Wi-Fi 扫描、系统/内核日志、conntrack、存储、软件包、时间服务、被动网络诊断、安全审计和合并客户端清单。

`router_network_diagnostics` 只分析路由器现有状态，不会主动向公网发送 ping 或 DNS 探测。`router_packages` 使用 OpenWrt 25.12 的 `rpc-sys.packagelist`，返回安装/world 集合而不是完整软件源目录。

没有提供以下能力：

```text
uci.set / uci.delete / uci.apply
file.exec / file.write / file.remove
system.reboot
luci.setPassword
hostapd.*.del_client
```

## 测试

测试使用本机模拟 `/ubus/` 服务，不连接或修改真实路由器：

```powershell
npm test
```

## 一次性真实连接检查

在 PowerShell 中使用安全密码提示，不把密码写入文件：

```powershell
$secure = Read-Host 'LuCI root password' -AsSecureString
$ptr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
try {
  $env:OPENWRT_PASSWORD = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr)
  $env:OPENWRT_URL = 'http://router.example.invalid'
  $env:OPENWRT_USERNAME = 'root'
  $env:OPENWRT_ALLOW_INSECURE_HTTP = '1'
  npm run check:live
}
finally {
  [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr)
  Remove-Item Env:OPENWRT_PASSWORD -ErrorAction SilentlyContinue
}
```

该检查只调用 `system.board`、`system.info` 和 `luci.getVersion`。

## 目标路由器核验范围

通过已登录 LuCI 页面确认以下模块在目标路由器上存在且可正常读取，没有出现 RPC access denied：

- 活动 IPv4/IPv6 路由、策略规则和邻居表
- nftables `fw4` 运行时状态
- 系统日志
- Wi-Fi 信道分析
- 软件包管理器
- 网络诊断

实现方法与 OpenWrt 25.12 使用的 LuCI/rpcd 接口保持一致；若将来更换固件或裁剪 LuCI 软件包，可先调用 `router_capabilities` 重新核对实际 ubus 方法。
