const ZERO_SESSION = "00000000000000000000000000000000";
const DEFAULT_MAX_RESPONSE_BYTES = 2 * 1024 * 1024;

export class UbusError extends Error {
  constructor(message, { statusCode, cause } = {}) {
    super(message, { cause });
    this.name = "UbusError";
    this.statusCode = statusCode;
  }
}

export class OpenWrtClient {
  #endpoint;
  #username;
  #password;
  #timeoutMs;
  #maxResponseBytes;
  #sessionId = null;
  #sessionExpiresAt = 0;
  #requestId = 1;
  #loginPromise = null;

  constructor({
    url,
    username = "root",
    password,
    allowInsecureHttp = false,
    timeoutMs = 10_000,
    maxResponseBytes = DEFAULT_MAX_RESPONSE_BYTES,
  }) {
    if (!url) throw new Error("OPENWRT_URL is required");
    if (!password) throw new Error("OPENWRT_PASSWORD is required");

    const base = new URL(url);
    if (base.username || base.password) {
      throw new Error("Do not embed credentials in OPENWRT_URL; use environment variables");
    }
    if (base.protocol !== "https:" && !(base.protocol === "http:" && allowInsecureHttp)) {
      throw new Error(
        "Plain HTTP is disabled. Use LuCI HTTPS or explicitly set OPENWRT_ALLOW_INSECURE_HTTP=1 for a trusted LAN.",
      );
    }

    this.#endpoint = new URL("/ubus/", base);
    this.#username = username;
    this.#password = password;
    this.#timeoutMs = timeoutMs;
    this.#maxResponseBytes = maxResponseBytes;
  }

  get endpoint() {
    return this.#endpoint.toString();
  }

  async list(objectNames = []) {
    return this.#jsonRpc("list", objectNames.length ? objectNames : undefined);
  }

  async call(object, method, args = {}, options = {}) {
    await this.#ensureSession();

    try {
      return await this.#callWithSession(object, method, args, options.timeoutMs);
    } catch (error) {
      if (!(error instanceof UbusError) || error.statusCode !== 6) throw error;

      // UBUS_STATUS_PERMISSION_DENIED commonly indicates an expired rpcd session.
      this.#sessionId = null;
      this.#sessionExpiresAt = 0;
      await this.#ensureSession();
      return this.#callWithSession(object, method, args, options.timeoutMs);
    }
  }

  async optionalCall(object, method, args = {}, options = {}) {
    try {
      return { supported: true, value: await this.call(object, method, args, options) };
    } catch (error) {
      if (error instanceof UbusError && [3, 4, 8].includes(error.statusCode)) {
        return {
          supported: false,
          reason: `ubus method ${object}.${method} is unavailable`,
        };
      }
      throw error;
    }
  }

  async #callWithSession(object, method, args, timeoutMs) {
    const result = await this.#jsonRpc("call", [this.#sessionId, object, method, args], timeoutMs);
    return unwrapUbusResult(result, `${object}.${method}`);
  }

  async #ensureSession() {
    if (this.#sessionId && Date.now() < this.#sessionExpiresAt) return;
    if (!this.#loginPromise) {
      this.#loginPromise = this.#login().finally(() => {
        this.#loginPromise = null;
      });
    }
    await this.#loginPromise;
  }

  async #login() {
    const result = await this.#jsonRpc("call", [
      ZERO_SESSION,
      "session",
      "login",
      { username: this.#username, password: this.#password },
    ]);
    const payload = unwrapUbusResult(result, "session.login");
    const sessionId = payload?.ubus_rpc_session;
    if (typeof sessionId !== "string" || !/^[a-f0-9]{32}$/i.test(sessionId)) {
      throw new UbusError("LuCI login succeeded without a valid ubus session id");
    }

    const lifetimeSeconds = Number(payload.expires ?? payload.timeout ?? 300);
    this.#sessionId = sessionId;
    // Refresh early instead of racing the rpcd expiry boundary.
    this.#sessionExpiresAt = Date.now() + Math.max(30, lifetimeSeconds - 20) * 1000;
  }

  async #jsonRpc(method, params, timeoutMs = this.#timeoutMs) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    const body = { jsonrpc: "2.0", id: this.#requestId++, method };
    if (params !== undefined) body.params = params;

    try {
      const response = await fetch(this.#endpoint, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
        },
        body: JSON.stringify(body),
        signal: controller.signal,
      });

      if (!response.ok) {
        throw new UbusError(`LuCI HTTP request failed with status ${response.status}`);
      }

      const declaredLength = Number(response.headers.get("content-length") ?? 0);
      if (declaredLength > this.#maxResponseBytes) {
        throw new UbusError(`LuCI response exceeds ${this.#maxResponseBytes} bytes`);
      }

      const text = await response.text();
      if (Buffer.byteLength(text, "utf8") > this.#maxResponseBytes) {
        throw new UbusError(`LuCI response exceeds ${this.#maxResponseBytes} bytes`);
      }

      let envelope;
      try {
        envelope = JSON.parse(text);
      } catch (cause) {
        throw new UbusError("LuCI returned invalid JSON", { cause });
      }

      if (envelope.error) {
        throw new UbusError(`JSON-RPC error ${envelope.error.code}: ${envelope.error.message}`);
      }
      if (!("result" in envelope)) throw new UbusError("LuCI response has no result field");
      return envelope.result;
    } catch (error) {
      if (error?.name === "AbortError") {
        throw new UbusError(`LuCI request timed out after ${timeoutMs} ms`);
      }
      throw error;
    } finally {
      clearTimeout(timer);
    }
  }
}

function unwrapUbusResult(result, operation) {
  if (!Array.isArray(result) || typeof result[0] !== "number") {
    throw new UbusError(`Malformed ubus result for ${operation}`);
  }
  const [statusCode, payload] = result;
  if (statusCode !== 0) {
    throw new UbusError(`ubus call ${operation} failed with status ${statusCode}`, { statusCode });
  }
  return payload ?? {};
}

export function sanitizeForModel(value, depth = 0) {
  if (depth > 24) return "[MAX_DEPTH]";
  if (Array.isArray(value)) return value.map((item) => sanitizeForModel(item, depth + 1));
  if (typeof value === "string") {
    return value
      .replace(/\b[a-f0-9]{32}\b/gi, "[REDACTED_SESSION]")
      .replace(/\b(Bearer|Basic)\s+[A-Za-z0-9+/._~-]+={0,2}/gi, "$1 [REDACTED]")
      .replace(/([a-z][a-z0-9+.-]*:\/\/)[^\s/:@]+:[^\s/@]+@/gi, "$1[REDACTED]@");
  }
  if (!value || typeof value !== "object") return value;

  const result = {};
  for (const [key, child] of Object.entries(value)) {
    if (/password|passwd|secret|token|credential|cookie|private[_-]?key|(^|[_-])psk($|[_-])|community|auth(?:entication)?[_-]?(?:key|data|material)|^key$/i.test(key)) {
      result[key] = "[REDACTED]";
    } else {
      result[key] = sanitizeForModel(child, depth + 1);
    }
  }
  return result;
}

