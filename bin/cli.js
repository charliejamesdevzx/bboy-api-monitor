#!/usr/bin/env node
import { createReadStream } from 'node:fs';
import { parseArgs } from 'node:util';
import { ConfigError, parseConfig, runChecks, watch } from '../src/index.js';

const HELP = `Usage: bboy-api-monitor check <config.json> [--json]
       bboy-api-monitor watch <config.json> [--interval <seconds>] [--json]

Only monitor endpoints that you own or are authorised to monitor.

  --interval <seconds>  Pause between rounds in watch, 10 or more (default 60)
  --json                Print one line of JSON per round
  -h, --help            Show this help

Exit codes: 0 all healthy, or watch stopped with Ctrl+C; 1 something is unhealthy;
2 usage or config error`;

const MAX_CONFIG_BYTES = 4_000_000;

/** @param {string} message @param {number} code */
function stop(message, code) {
  console.error(message);
  return code;
}

/** @param {string} path */
async function read(path) {
  /** @type {Buffer[]} */
  const chunks = [];
  let size = 0;
  try {
    for await (const chunk of createReadStream(path)) {
      size += chunk.length;
      if (size > MAX_CONFIG_BYTES) break;
      chunks.push(chunk);
    }
  } catch (error) {
    const code = error instanceof Error && 'code' in error ? error.code : 'unknown error';
    throw new ConfigError(`Cannot read the config file (${code})`);
  }
  if (size > MAX_CONFIG_BYTES) throw new ConfigError('Config is too large');
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks));
  } catch {
    throw new ConfigError('Config is not valid UTF-8');
  }
}

/** @param {import('../src/index.js').Round} round @param {boolean} json */
function print(round, json) {
  if (json) return console.log(JSON.stringify(round));
  console.log(round.checkedAt);
  for (const { healthy, name, method, url, status, redirect, timings, problems } of round.results) {
    const facts = [method, url, status, `${timings.totalMs} ms`].filter((v) => v !== undefined);
    console.log(`${healthy ? 'OK  ' : 'FAIL'} ${name}: ${facts.join(' ')}`);
    for (const problem of problems) console.log(`     ${problem}`);
    if (redirect !== undefined) console.log(`     redirects to ${redirect}`);
  }
}

/** @returns {Promise<number>} the exit code */
async function main() {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      interval: { type: 'string' },
      json: { type: 'boolean', default: false },
      help: { type: 'boolean', short: 'h', default: false },
    },
  });
  if (values.help) {
    console.log(HELP);
    return 0;
  }
  const [command, path, ...extra] = positionals;
  const { interval, json } = values;
  if (path === undefined || extra.length > 0 || (command !== 'check' && command !== 'watch')) {
    return stop(HELP, 2);
  }
  if (command === 'check' && interval !== undefined) {
    return stop('--interval applies only to watch', 2);
  }
  const config = parseConfig(await read(path));
  if (command === 'check') {
    const round = await runChecks(config);
    print(round, json);
    return round.healthy ? 0 : 1;
  }
  const controller = new AbortController();
  // Each handler runs once, so a second Ctrl+C ends the process in the usual way.
  for (const name of ['SIGINT', 'SIGTERM']) process.once(name, () => controller.abort());
  await watch(config, {
    intervalSeconds: Number(interval ?? 60),
    signal: controller.signal,
    onRound: (round) => print(round, json),
  });
  return 0;
}

/** @type {number} */
let code;
try {
  code = await main();
} catch (error) {
  code = stop(`Error: ${error instanceof Error ? error.message : String(error)}`, 2);
}
// A DNS lookup that has timed out cannot be cancelled and would delay a normal exit.
process.stdout.write('', () => process.exit(code));
