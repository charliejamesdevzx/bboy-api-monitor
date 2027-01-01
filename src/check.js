import { lookup } from 'node:dns/promises';
import http from 'node:http';
import https from 'node:https';
import { isIP } from 'node:net';
import { classifyAddress } from './address.js';

/**
 * @typedef {import('./config.js').Endpoint} Endpoint
 * @typedef {(hostname: string) => Promise<{ address: string }[]>} Resolve
 * @typedef {{ dnsMs?: number, connectMs?: number, tlsMs?: number, firstByteMs?: number, totalMs: number }} Timings
 *   Milliseconds since the check began, at the end of each step.
 * @typedef {{
 *   name: string, url: string, method: string, healthy: boolean, problems: string[],
 *   status?: number, redirect?: string, timings: Timings,
 * }} CheckResult
 */

/** A failure whose message is safe to show. */
class CheckError extends Error {}

/** How long to try one address of several before also trying the next. */
const ATTEMPT_TIMEOUT_MS = 1000;

/** @type {Resolve} */
const systemResolve = (hostname) => lookup(hostname, { all: true, order: 'verbatim' });

/**
 * Describes a URL without its query, fragment or credentials, any of which may hold secrets.
 * @param {URL} url
 */
export function redactUrl(url) {
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return `${url.protocol}[redacted]`;
  const path = url.pathname.length > 300 ? `${url.pathname.slice(0, 300)}…` : url.pathname;
  return `${url.protocol}//${url.host}${path}${url.search ? '?[redacted]' : ''}`;
}

/** @param {unknown} error */
function describeError(error) {
  if (error instanceof CheckError) return error.message;
  const code = error instanceof Error && 'code' in error ? error.code : undefined;
  return `request failed (${typeof code === 'string' && /^\w+$/.test(code) ? code : 'unknown error'})`;
}

/**
 * Settles with the promise, or rejects as soon as the signal aborts.
 * @template T
 * @param {Promise<T>} promise
 * @param {AbortSignal} signal
 * @returns {Promise<T>}
 */
function untilAborted(promise, signal) {
  return new Promise((resolve, reject) => {
    const abort = () => reject(signal.reason);
    if (signal.aborted) abort();
    signal.addEventListener('abort', abort, { once: true });
    promise.then(resolve, reject).finally(() => signal.removeEventListener('abort', abort));
  });
}

/**
 * Resolves the host once and checks every address. One unacceptable address blocks the endpoint.
 * @param {Endpoint} endpoint
 * @param {Resolve} resolve
 */
async function safeAddresses({ url, allowPrivate }, resolve) {
  const host = url.hostname.replace(/^\[|\]$/g, '');
  const found = isIP(host) ? [{ address: host }] : await resolve(host);
  if (found.length === 0) throw new CheckError('the host has no addresses');
  return found.map(({ address }) => {
    const { access, kind } = classifyAddress(address);
    if (access === 'forbidden') {
      throw new CheckError(`blocked: the host has a ${kind} address, which is never allowed`);
    }
    if (access === 'private' && !allowPrivate) {
      throw new CheckError(`blocked: the host has a ${kind} address and allowPrivate is not set`);
    }
    return { address, family: isIP(address) };
  });
}

/**
 * Sends the request to one of the checked addresses and nowhere else.
 * @param {Endpoint} endpoint
 * @param {{ address: string, family: number }[]} addresses
 * @param {AbortSignal} signal
 * @param {(step: 'connectMs' | 'tlsMs' | 'firstByteMs') => void} mark
 * @returns {Promise<{ status: number, headers: http.IncomingHttpHeaders, body: Buffer, truncated: boolean }>}
 */
function send(endpoint, addresses, signal, mark) {
  const { url, method, headers, maxBodyBytes } = endpoint;
  const first = addresses[0];
  if (!first) throw new CheckError('the host has no addresses');
  const secure = url.protocol === 'https:';
  // An agent of our own ignores proxy settings in the environment, which would bypass the address
  // checks. rejectUnauthorized is explicit so that NODE_TLS_REJECT_UNAUTHORIZED cannot disable it.
  const agent = new (secure ? https : http).Agent({
    keepAlive: false,
    rejectUnauthorized: true,
    autoSelectFamily: true,
    autoSelectFamilyAttemptTimeout: ATTEMPT_TIMEOUT_MS,
  });
  return new Promise((resolve, reject) => {
    const request = (secure ? https : http).request({
      protocol: url.protocol,
      hostname: url.hostname.replace(/^\[|\]$/g, ''),
      port: url.port || (secure ? 443 : 80),
      path: url.pathname + url.search,
      method,
      headers: { 'user-agent': 'bboy-api-monitor', ...headers, 'accept-encoding': 'identity' },
      agent,
      signal,
      insecureHTTPParser: false,
      lookup: (_hostname, options, callback) => {
        if (options.all) callback(null, addresses);
        else callback(null, first.address, first.family);
      },
    });
    request.on('socket', (socket) => {
      socket.once('connect', () => mark('connectMs'));
      socket.once('secureConnect', () => mark('tlsMs'));
    });
    request.on('error', reject);
    // Without this, Node drops the connection and the request never settles, even on a timeout.
    request.on('upgrade', (response, socket) => {
      mark('firstByteMs');
      socket.destroy();
      resolve({
        status: response.statusCode ?? 0,
        headers: response.headers,
        body: Buffer.alloc(0),
        truncated: false,
      });
    });
    request.on('response', (response) => {
      mark('firstByteMs');
      /** @type {Buffer[]} */
      const chunks = [];
      let size = 0;
      /** @param {boolean} truncated */
      const finish = (truncated) => {
        resolve({
          status: response.statusCode ?? 0,
          headers: response.headers,
          body: Buffer.concat(chunks).subarray(0, maxBodyBytes),
          truncated,
        });
        request.destroy();
      };
      response.on('data', (/** @type {Buffer} */ chunk) => {
        if (size > maxBodyBytes) return;
        chunks.push(chunk);
        size += chunk.length;
        if (size > maxBodyBytes) finish(true);
      });
      response.on('end', () => finish(false));
      response.on('error', reject);
    });
    request.end();
  });
}

/** @param {string | undefined} location @param {URL} base */
function describeRedirect(location, base) {
  if (location === undefined || !URL.canParse(location, base.href)) return undefined;
  return redactUrl(new URL(location, base));
}

/**
 * Checks one endpoint. Every failure becomes a problem in the result, except that aborting the
 * given signal rejects with its reason.
 * @param {Endpoint} endpoint
 * @param {{ resolve?: Resolve, signal?: AbortSignal }} [options]
 * @returns {Promise<CheckResult>}
 */
export async function checkEndpoint(endpoint, { resolve = systemResolve, signal } = {}) {
  const { name, url, method, expectedStatus, maxLatencyMs, bodyIncludes, timeoutMs } = endpoint;
  signal?.throwIfAborted();
  const start = performance.now();
  const elapsed = () => Math.round((performance.now() - start) * 10) / 10;
  /** @type {Omit<Timings, 'totalMs'>} */
  const timings = {};
  /** @type {string[]} */
  const problems = [];
  /** @type {{ status?: number, redirect?: string }} */
  const seen = {};

  const controller = new AbortController();
  const cancel = () => controller.abort(signal?.reason);
  signal?.addEventListener('abort', cancel, { once: true });
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const addresses = await untilAborted(safeAddresses(endpoint, resolve), controller.signal);
    timings.dnsMs = elapsed();
    const response = await send(endpoint, addresses, controller.signal, (step) => {
      timings[step] = elapsed();
    });
    const { status, headers, body, truncated } = response;
    seen.status = status;
    const isRedirect = status >= 300 && status < 400;
    const redirect = isRedirect ? describeRedirect(headers.location, url) : undefined;
    if (redirect !== undefined) seen.redirect = redirect;

    const statusFits = expectedStatus
      ? expectedStatus.includes(status)
      : status >= 200 && status < 300;
    if (!statusFits) {
      const wanted = expectedStatus?.join(' or ') ?? '2xx';
      const note = isRedirect ? '; redirects are not followed' : '';
      problems.push(`expected status ${wanted}, got ${status}${note}`);
    }
    if (bodyIncludes !== undefined && !body.includes(bodyIncludes)) {
      const encoding = headers['content-encoding'];
      if (encoding !== undefined && encoding !== 'identity') {
        problems.push('the body is compressed, so its text could not be checked');
      } else if (truncated) {
        problems.push(`expected text not found in the first ${endpoint.maxBodyBytes} bytes`);
      } else problems.push('expected text not found in the body');
    }
  } catch (error) {
    signal?.throwIfAborted();
    problems.push(
      controller.signal.aborted ? `timed out after ${timeoutMs} ms` : describeError(error),
    );
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener('abort', cancel);
  }
  const totalMs = elapsed();
  if (maxLatencyMs !== undefined && seen.status !== undefined && totalMs > maxLatencyMs) {
    problems.push(`took ${totalMs} ms, over the limit of ${maxLatencyMs} ms`);
  }
  return {
    name,
    url: redactUrl(url),
    method,
    healthy: problems.length === 0,
    problems,
    ...seen,
    timings: { ...timings, totalMs },
  };
}
