import { sanitizeForModel } from "./openwrt-client.mjs";
import { clientFromEnvironment } from "./server.mjs";

try {
  const client = clientFromEnvironment();
  const [board, info, version] = await Promise.all([
    client.call("system", "board"),
    client.call("system", "info"),
    client.call("luci", "getVersion"),
  ]);

  console.log(JSON.stringify(sanitizeForModel({
    connected: true,
    endpoint: client.endpoint,
    board,
    info,
    version,
  }), null, 2));
} catch (error) {
  console.error(error instanceof Error ? error.message : String(error));
  process.exitCode = 1;
}
