#!/usr/bin/env node
import { serveStdio } from "@modelcontextprotocol/server/stdio";

import { createServer } from "./server.mjs";

try {
  serveStdio(() => createServer());
  console.error("OpenWrt LuCI read-only MCP server started on stdio");
} catch (error) {
  console.error(error instanceof Error ? error.message : String(error));
  process.exitCode = 1;
}
