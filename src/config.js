import { validateHeaderName, validateHeaderValue } from 'node:http';
import { isIP } from 'node:net';

export const MAX_CONFIG_LENGTH = 1_000_000;
export const MAX_ENDPOINTS = 100;
export const MAX_CONCURRENCY = 10;
export const MAX_TIMEOUT_MS = 60_000;
export const MAX_BODY_BYTES = 10_000_000;

/** A mistake in the config. The message never contains a URL query, header value or secret. */
export class ConfigError extends Error {
  /** @param {string} message */
  constructor(message) {
    super(message);
    this.name = 'ConfigError';
  }
}

/**
 * @typedef {{
 *   name: string, url: URL, method: 'GET' | 'HEAD', headers: Record<string, string>,
 *   allowPrivate: boolean, expectedStatus: number[] | undefined, maxLatencyMs: number | undefined,
 *   bodyIncludes: string | undefined, timeoutMs: number, maxBodyBytes: number,
 * }} Endpoint
 * @typedef {{ endpoints: Endpoint[], concurrency: number }} Config
 */

/** Headers that may be written out in the config. Any other must come from the environment. */
const LITERAL_HEADERS = ['accept', 'accept-language', 'cache-control', 'user-agent'];
/** Headers that control routing, framing or decoding, which this tool sets itself. */
const FORBIDDEN_HEADERS = [
  'accept-encoding',
  'connection',
  'content-length',
  'expect',
  'host',
  'http2-settings',
  'keep-alive',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
];

/** @param {unknown} value @returns {value is Record<string, unknown>} */
const isObject = (value) => typeof value === 'object' && value !== null && !Array.isArray(value);

/**
 * @param {Record<string, unknown>} object
 * @param {string[]} allowed
 * @param {string} label
 */
function assertKeys(object, allowed, label) {
  if (Object.keys(object).some((key) => !allowed.includes(key))) {
    throw new ConfigError(`${label} has an unsupported property; allowed: ${allowed.join(', ')}`);
  }
}

/**
 * @param {unknown} value
 * @param {string} label
 * @param {[number, number]} range
 * @returns {number}
 */
function integer(value, label, [min, max]) {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < min || value > max) {
    throw new ConfigError(`${label} must be a whole number from ${min} to ${max}`);
  }
  return value;
}

/**
 * Returns the host exactly as URL parsing would spell it, so that both sides compare equal.
 * @param {unknown} value
 * @param {string} label
 */
function hostName(value, label) {
  const host = typeof value === 'string' ? value : '';
  const bare = isIP(host) === 6 ? `[${host}]` : host;
  if (/^(?:\[[0-9A-Fa-f:.]+\]|[\p{L}\p{M}\p{N}._-]+)$/u.test(bare) && bare.length <= 253) {
    const url = `http://${bare}`;
    if (URL.canParse(url)) return new URL(url).hostname;
  }
  throw new ConfigError(
    `${label} must be a host name or address, without scheme, port or wildcard`,
  );
}

/** @param {unknown} value @returns {Map<string, boolean>} */
function parseHosts(value) {
  if (!Array.isArray(value) || value.length === 0) {
    throw new ConfigError('allowedHosts must list every host you are authorised to monitor');
  }
  /** @type {Map<string, boolean>} */
  const hosts = new Map();
  value.forEach((item, i) => {
    const label = `allowedHosts entry ${i + 1}`;
    /** @type {Record<string, unknown>} */
    const entry = isObject(item) ? item : { host: item };
    assertKeys(entry, ['host', 'allowPrivate'], label);
    const { allowPrivate = false } = entry;
    if (typeof allowPrivate !== 'boolean') {
      throw new ConfigError(`${label}: allowPrivate must be true or false`);
    }
    const host = hostName(entry.host, label);
    if (hosts.has(host)) throw new ConfigError(`${label} repeats an earlier host`);
    hosts.set(host, allowPrivate);
  });
  return hosts;
}

/**
 * @param {unknown} value
 * @param {string} label
 * @param {NodeJS.ProcessEnv} env
 */
function parseHeaders(value, label, env) {
  if (!isObject(value)) throw new ConfigError(`${label}: headers must be an object`);
  /** @type {Record<string, string>} */
  const headers = Object.create(null);
  let fromEnvironment = false;
  for (const [rawName, source] of Object.entries(value)) {
    const name = rawName.toLowerCase();
    try {
      validateHeaderName(name);
    } catch {
      throw new ConfigError(`${label} has an invalid header name`);
    }
    if (FORBIDDEN_HEADERS.includes(name) || name.startsWith('proxy-')) {
      throw new ConfigError(`${label}: the ${name} header cannot be set`);
    }
    if (name in headers) throw new ConfigError(`${label} repeats the ${name} header`);
    let text;
    if (typeof source === 'string') {
      if (!LITERAL_HEADERS.includes(name)) {
        throw new ConfigError(
          `${label}: the ${name} header must name an environment variable, as in {"env": "NAME"}`,
        );
      }
      text = source;
    } else {
      if (!isObject(source)) throw new ConfigError(`${label}: the ${name} header is not valid`);
      assertKeys(source, ['env', 'scheme'], `${label}: the ${name} header`);
      const { env: variable, scheme } = source;
      if (typeof variable !== 'string' || !/^[A-Za-z_][A-Za-z0-9_]{0,199}$/.test(variable)) {
        throw new ConfigError(`${label}: the ${name} header needs a valid "env" name`);
      }
      if (scheme !== undefined && scheme !== 'Bearer' && scheme !== 'Basic') {
        throw new ConfigError(`${label}: the ${name} header scheme must be Bearer or Basic`);
      }
      const secret = Object.hasOwn(env, variable) ? env[variable] : undefined;
      // The name is not repeated here: it could be a secret written in the wrong place.
      if (!secret) {
        throw new ConfigError(`${label}: the environment variable for ${name} is not set`);
      }
      text = scheme ? `${scheme} ${secret}` : secret;
      fromEnvironment = true;
    }
    try {
      validateHeaderValue(name, text);
    } catch {
      throw new ConfigError(`${label}: the ${name} header value has characters not allowed`);
    }
    headers[name] = text;
  }
  return { headers, fromEnvironment };
}

/** @param {unknown} value @param {string} label */
function parseUrl(value, label) {
  if (typeof value !== 'string' || value.length > 8000 || !URL.canParse(value)) {
    throw new ConfigError(`${label}: url is not a valid URL`);
  }
  const url = new URL(value);
  if (url.protocol !== 'https:' && url.protocol !== 'http:') {
    throw new ConfigError(`${label}: url must use https or http`);
  }
  if (url.username || url.password) {
    throw new ConfigError(`${label}: url must not contain a user name or password`);
  }
  url.hash = '';
  return url;
}

/** @param {unknown} value @param {string} label */
function parseStatus(value, label) {
  if (value === undefined) return undefined;
  const list = Array.isArray(value) ? value : [value];
  if (list.length === 0) throw new ConfigError(`${label}: expectedStatus is empty`);
  return list.map((status) => integer(status, `${label}: expectedStatus`, [200, 599]));
}

const ENDPOINT_KEYS = [
  'name',
  'url',
  'method',
  'headers',
  'expectedStatus',
  'maxLatencyMs',
  'bodyIncludes',
  'timeoutMs',
  'maxBodyBytes',
];

/**
 * @param {unknown} raw
 * @param {number} i
 * @param {Map<string, boolean>} hosts
 * @param {NodeJS.ProcessEnv} env
 * @returns {Endpoint}
 */
function parseEndpoint(raw, i, hosts, env) {
  const label = `Endpoint ${i + 1}`;
  if (!isObject(raw)) throw new ConfigError(`${label} must be an object`);
  assertKeys(raw, ENDPOINT_KEYS, label);
  const { name, method = 'GET', bodyIncludes, maxLatencyMs } = raw;
  if (typeof name !== 'string' || !/^[^\p{C}\p{Zl}\p{Zp}]{1,100}$/u.test(name)) {
    throw new ConfigError(`${label} needs a name of 1 to 100 printable characters`);
  }
  const url = parseUrl(raw.url, label);
  const allowPrivate = hosts.get(url.hostname);
  if (allowPrivate === undefined) {
    throw new ConfigError(`${label}: the host of its url is not in allowedHosts`);
  }
  if (method !== 'GET' && method !== 'HEAD') {
    throw new ConfigError(`${label}: method must be GET or HEAD`);
  }
  if (bodyIncludes !== undefined) {
    if (typeof bodyIncludes !== 'string' || bodyIncludes === '' || bodyIncludes.length > 10_000) {
      throw new ConfigError(`${label}: bodyIncludes must be text of 1 to 10000 characters`);
    }
    if (method === 'HEAD') throw new ConfigError(`${label}: a HEAD response has no body to check`);
  }
  const { headers, fromEnvironment } = parseHeaders(raw.headers ?? {}, label, env);
  if (fromEnvironment && url.protocol === 'http:' && !allowPrivate) {
    throw new ConfigError(`${label}: headers from the environment need an https url`);
  }
  return {
    name,
    url,
    method,
    headers,
    allowPrivate,
    expectedStatus: parseStatus(raw.expectedStatus, label),
    maxLatencyMs:
      maxLatencyMs === undefined
        ? undefined
        : integer(maxLatencyMs, `${label}: maxLatencyMs`, [1, MAX_TIMEOUT_MS]),
    bodyIncludes,
    timeoutMs: integer(raw.timeoutMs ?? 10_000, `${label}: timeoutMs`, [1, MAX_TIMEOUT_MS]),
    maxBodyBytes: integer(raw.maxBodyBytes ?? 1_000_000, `${label}: maxBodyBytes`, [
      1,
      MAX_BODY_BYTES,
    ]),
  };
}

/**
 * Checks a config given as JSON text or as an object, and reads the environment variables its
 * headers name.
 * @param {unknown} input
 * @param {NodeJS.ProcessEnv} [env]
 * @returns {Config}
 */
export function parseConfig(input, env = process.env) {
  let data = input;
  if (typeof input === 'string') {
    if (input.length > MAX_CONFIG_LENGTH) throw new ConfigError('Config is too large');
    try {
      data = JSON.parse(input.replace(/^\uFEFF/, ''));
    } catch {
      // The engine's message quotes the source, which may include a private URL.
      throw new ConfigError('Config is not valid JSON');
    }
  }
  if (!isObject(data)) throw new ConfigError('Config must be an object');
  assertKeys(data, ['allowedHosts', 'endpoints', 'concurrency'], 'Config');
  const hosts = parseHosts(data.allowedHosts);
  const { endpoints } = data;
  if (!Array.isArray(endpoints) || endpoints.length === 0 || endpoints.length > MAX_ENDPOINTS) {
    throw new ConfigError(`endpoints must be a list of 1 to ${MAX_ENDPOINTS} items`);
  }
  const parsed = endpoints.map((raw, i) => parseEndpoint(raw, i, hosts, env));
  if (new Set(parsed.map(({ name }) => name)).size < parsed.length) {
    throw new ConfigError('Endpoint names must be unique');
  }
  return {
    endpoints: parsed,
    concurrency: integer(data.concurrency ?? 4, 'concurrency', [1, MAX_CONCURRENCY]),
  };
}
