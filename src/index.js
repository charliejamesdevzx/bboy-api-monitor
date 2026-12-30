import { setTimeout as delay } from 'node:timers/promises';
import { checkEndpoint } from './check.js';

export { classifyAddress } from './address.js';
export { checkEndpoint, redactUrl } from './check.js';
export { ConfigError, parseConfig } from './config.js';

export const MIN_INTERVAL_SECONDS = 10;
export const MAX_INTERVAL_SECONDS = 86_400;

/**
 * @typedef {import('./check.js').CheckResult} CheckResult
 * @typedef {import('./config.js').Config} Config
 * @typedef {{ healthy: boolean, checkedAt: string, results: CheckResult[] }} Round
 * @typedef {{ resolve?: import('./check.js').Resolve, signal?: AbortSignal }} Options
 */

/**
 * Checks every endpoint once, a few at a time. Results keep the order of the config.
 * @param {Config} config from `parseConfig`
 * @param {Options} [options] `resolve` replaces the DNS lookup; its answers are checked the same way
 * @returns {Promise<Round>}
 */
export async function runChecks({ endpoints, concurrency }, options = {}) {
  const checkedAt = new Date().toISOString();
  /** @type {CheckResult[]} */
  const results = [];
  const queue = endpoints.entries();
  const work = async () => {
    // The workers share one iterator, so each endpoint is taken exactly once.
    for (const [i, endpoint] of queue) results[i] = await checkEndpoint(endpoint, options);
  };
  await Promise.all(Array.from({ length: Math.min(concurrency, endpoints.length) }, work));
  return { healthy: results.every(({ healthy }) => healthy), checkedAt, results };
}

/**
 * Repeats the checks until the signal aborts, then returns. Rounds never overlap: the interval
 * is the pause between the end of one and the start of the next.
 * @param {Config} config
 * @param {Options & {
 *   intervalSeconds: number,
 *   signal: AbortSignal,
 *   onRound: (round: Round) => void,
 *   sleep?: (ms: number, signal: AbortSignal) => Promise<unknown>,
 * }} options
 */
export async function watch(config, options) {
  const {
    intervalSeconds,
    signal,
    onRound,
    sleep = (ms, abort) => delay(ms, undefined, { signal: abort }),
  } = options;
  if (!(intervalSeconds >= MIN_INTERVAL_SECONDS && intervalSeconds <= MAX_INTERVAL_SECONDS)) {
    throw new RangeError(
      `Interval must be from ${MIN_INTERVAL_SECONDS} to ${MAX_INTERVAL_SECONDS} seconds`,
    );
  }
  while (!signal.aborted) {
    /** @type {Round} */
    let round;
    try {
      round = await runChecks(config, options);
    } catch (error) {
      if (signal.aborted) return;
      throw error;
    }
    onRound(round);
    try {
      await sleep(intervalSeconds * 1000, signal);
    } catch (error) {
      if (!signal.aborted) throw error;
    }
  }
}
