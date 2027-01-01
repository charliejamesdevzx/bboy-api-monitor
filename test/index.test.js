import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { after, test } from 'node:test';
import { parseConfig, runChecks, watch } from '../src/index.js';

const SECRET = 'SENTINELvalue';

/** @type {import('node:http').RequestListener} */
const listener = (request, response) => {
  requests.push(request);
  const { pathname } = new URL(request.url ?? '/', 'http://x');
  if (pathname === '/status') response.writeHead(503).end('down');
  else if (pathname === '/redirect') {
    response.writeHead(302, { location: `/ok?token=${SECRET}` }).end();
  } else if (pathname === '/metadata') {
    response.writeHead(302, { location: 'http://169.254.169.254/latest' }).end();
  } else if (pathname === '/upgrade') {
    response.writeHead(101, { connection: 'Upgrade', upgrade: 'websocket' }).end();
  } else if (pathname === '/big') response.end('x'.repeat(200_000));
  else if (pathname === '/gzip') response.writeHead(200, { 'content-encoding': 'gzip' }).end('?');
  else if (pathname === '/cut') {
    response.writeHead(200, { 'content-length': 100 });
    response.write('part');
    setTimeout(() => response.destroy(), 20);
  } else if (pathname === '/drip') {
    const timer = setInterval(() => response.write('.'), 20);
    response.on('close', () => clearInterval(timer));
  } else if (pathname === '/slow') setTimeout(() => response.end('late'), 150);
  else if (pathname !== '/hang') response.end('all is well');
};

/** @type {import('node:http').IncomingMessage[]} */
const requests = [];
const server = createServer(listener);
await new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(undefined)));
/** @param {import('node:net').Server} target */
const portOf = (target) => /** @type {import('node:net').AddressInfo} */ (target.address()).port;
const port = portOf(server);
after(() => {
  server.closeAllConnections();
  server.close();
});

/** Stands in for DNS. The .test names used here do not exist outside it. */
const loopback = async () => [{ address: '127.0.0.1' }];

/**
 * @param {object} endpoint
 * @param {{ resolve?: import('../src/check.js').Resolve, allowPrivate?: boolean, env?: NodeJS.ProcessEnv, signal?: AbortSignal }} [options]
 */
async function check(endpoint, { resolve = loopback, allowPrivate = true, env = {}, signal } = {}) {
  const config = parseConfig(
    {
      allowedHosts: [{ host: 'service.test', allowPrivate }],
      endpoints: [{ name: 'service', url: `http://service.test:${port}/ok`, ...endpoint }],
    },
    env,
  );
  const { results, healthy } = await runChecks(config, { resolve, ...(signal && { signal }) });
  const result = results[0];
  assert.ok(result);
  assert.equal(healthy, result.healthy);
  return result;
}

/** @param {string} path */
const at = (path) => ({ url: `http://service.test:${port}${path}` });

test('reports a healthy endpoint with ordered timings', async () => {
  const result = await check({ bodyIncludes: 'is well', expectedStatus: [200, 204] });
  assert.deepEqual(result.problems, []);
  assert.equal(result.status, 200);
  const { dnsMs = -1, connectMs = -1, firstByteMs = -1, totalMs } = result.timings;
  assert.ok(0 <= dnsMs && dnsMs <= connectMs && connectMs <= firstByteMs && firstByteMs <= totalMs);
  assert.equal(requests.at(-1)?.headers.host, `service.test:${port}`);
  const head = await check({ method: 'HEAD' });
  assert.equal(head.healthy, true);
  assert.equal(requests.at(-1)?.method, 'HEAD');
});

test('reports unexpected status, text and latency', async () => {
  assert.deepEqual((await check(at('/status'))).problems, ['expected status 2xx, got 503']);
  assert.equal((await check({ ...at('/status'), expectedStatus: 503 })).healthy, true);
  assert.deepEqual((await check({ bodyIncludes: 'absent' })).problems, [
    'expected text not found in the body',
  ]);
  assert.match((await check({ ...at('/slow'), maxLatencyMs: 50 })).problems[0] ?? '', /over the/);
  assert.match(
    (await check({ ...at('/gzip'), bodyIncludes: 'x' })).problems[0] ?? '',
    /compressed/,
  );
});

test('connects without a second lookup, only to the address that was checked', async () => {
  let calls = 0;
  const result = await check(
    {},
    {
      resolve: async (hostname) => {
        assert.equal(hostname, 'service.test');
        calls++;
        return [{ address: calls === 1 ? '127.0.0.1' : '169.254.169.254' }];
      },
    },
  );
  assert.equal(result.healthy, true);
  assert.equal(calls, 1);
});

test('blocks private and special addresses before connecting', async () => {
  const before = requests.length;
  for (const address of [
    '127.0.0.1',
    '10.0.0.1',
    '100.64.0.1',
    '::1',
    '::ffff:127.0.0.1',
    'fd12::1',
  ]) {
    const result = await check({}, { allowPrivate: false, resolve: async () => [{ address }] });
    assert.match(result.problems[0] ?? '', /^blocked: .*allowPrivate is not set$/, address);
  }
  for (const address of [
    '169.254.169.254',
    '::ffff:169.254.169.254',
    '0.0.0.0',
    '224.0.0.1',
    'x',
  ]) {
    const result = await check({}, { resolve: async () => [{ address }] });
    assert.match(result.problems[0] ?? '', /^blocked: .*never allowed$/, address);
  }
  const mixed = [{ address: '127.0.0.1' }, { address: '169.254.169.254' }];
  assert.equal((await check({}, { resolve: async () => mixed })).healthy, false);
  const oneBad = [{ address: '1.1.1.1' }, { address: '127.0.0.1' }];
  const result = await check({}, { allowPrivate: false, resolve: async () => oneBad });
  assert.match(result.problems[0] ?? '', /^blocked/);
  assert.equal(requests.length, before);
});

test('checks addresses written in the URL, without a lookup', async () => {
  const resolve = () => assert.fail('looked up an address');
  for (const [host, allowPrivate, healthy] of /** @type {const} */ ([
    ['127.0.0.1', true, true],
    ['127.0.0.1', false, false],
    ['169.254.169.254', true, false],
    ['::1', false, false],
  ])) {
    const shown = host.includes(':') ? `[${host}]` : host;
    const config = parseConfig({
      allowedHosts: [{ host, allowPrivate }],
      endpoints: [{ name: 'a', url: `http://${shown}:${port}/ok` }],
    });
    assert.equal((await runChecks(config, { resolve })).healthy, healthy, host);
  }
});

test('reports redirects without following them', async () => {
  const before = requests.length;
  const result = await check(at('/redirect'));
  assert.equal(result.redirect, `http://service.test:${port}/ok?[redacted]`);
  assert.deepEqual(result.problems, ['expected status 2xx, got 302; redirects are not followed']);
  const metadata = await check({ ...at('/metadata'), expectedStatus: 302 });
  assert.equal(metadata.healthy, true);
  assert.equal(metadata.redirect, 'http://169.254.169.254/latest');
  assert.equal(requests.length, before + 2);
});

test('reports a server that switches protocols', { timeout: 5000 }, async () => {
  const result = await check({ ...at('/upgrade'), timeoutMs: 1000 });
  assert.equal(result.status, 101);
  assert.deepEqual(result.problems, ['expected status 2xx, got 101']);
  assert.ok(result.timings.firstByteMs !== undefined);
});

test('the timeout covers lookup, waiting and a body that never ends', async () => {
  const never = () => new Promise(() => {});
  for (const [endpoint, resolve] of /** @type {const} */ ([
    [at('/hang'), loopback],
    [at('/drip'), loopback],
    [at('/ok'), never],
  ])) {
    const start = performance.now();
    const result = await check(
      { ...endpoint, timeoutMs: 200 },
      { resolve: /** @type {any} */ (resolve) },
    );
    assert.deepEqual(result.problems, ['timed out after 200 ms']);
    assert.ok(performance.now() - start < 3000);
  }
});

test('reads no more of the body than the limit', async () => {
  const limited = { ...at('/big'), maxBodyBytes: 1000 };
  assert.equal((await check(limited)).healthy, true);
  assert.equal((await check({ ...limited, bodyIncludes: 'x'.repeat(1000) })).healthy, true);
  assert.deepEqual((await check({ ...limited, bodyIncludes: 'x'.repeat(1001) })).problems, [
    'expected text not found in the first 1000 bytes',
  ]);
  const drip = await check({ ...at('/drip'), maxBodyBytes: 3, timeoutMs: 5000 });
  assert.equal(drip.healthy, true);
});

test('reports connection failures by code', async () => {
  assert.match((await check(at('/cut'))).problems[0] ?? '', /^request failed \(ECONNRESET\)$/);
  const closed = createServer();
  await new Promise((resolve) => closed.listen(0, '127.0.0.1', () => resolve(undefined)));
  const url = `http://service.test:${portOf(closed)}/`;
  await new Promise((resolve) => closed.close(resolve));
  assert.deepEqual((await check({ url })).problems, ['request failed (ECONNREFUSED)']);
  const failing = async () => {
    throw Object.assign(new Error(`lookup ${SECRET}`), { code: 'ENOTFOUND' });
  };
  assert.deepEqual((await check({}, { resolve: failing })).problems, [
    'request failed (ENOTFOUND)',
  ]);
  assert.match((await check({}, { resolve: async () => [] })).problems[0] ?? '', /no addresses/);
});

test('sends header values but never reports them, nor query strings', async () => {
  for (const path of ['/ok', '/status', '/redirect', '/cut']) {
    const result = await check(
      {
        ...at(`${path}?key=${SECRET}`),
        headers: { Authorization: { env: 'T', scheme: 'Bearer' } },
      },
      { env: { T: SECRET } },
    );
    assert.equal(requests.at(-1)?.headers.authorization, `Bearer ${SECRET}`);
    assert.equal(requests.at(-1)?.url, `${path}?key=${SECRET}`);
    assert.ok(!JSON.stringify(result).includes(SECRET));
  }
});

test('keeps order and respects the concurrency limit', async () => {
  let active = 0;
  let peak = 0;
  const config = parseConfig({
    allowedHosts: [{ host: 'service.test', allowPrivate: true }],
    concurrency: 3,
    endpoints: Array.from({ length: 12 }, (_, i) => ({ name: `n${i}`, ...at('/ok') })),
  });
  const { results } = await runChecks(config, {
    resolve: async () => {
      peak = Math.max(peak, ++active);
      await new Promise((resolve) => setTimeout(resolve, 10));
      active--;
      return loopback();
    },
  });
  assert.equal(peak, 3);
  assert.deepEqual(
    results.map(({ name }) => name),
    Array.from({ length: 12 }, (_, i) => `n${i}`),
  );
});

test('watch pauses between rounds, enforces the minimum and stops when aborted', async () => {
  const config = parseConfig({
    allowedHosts: [{ host: 'service.test', allowPrivate: true }],
    endpoints: [{ name: 'a', ...at('/ok') }],
  });
  const controller = new AbortController();
  const { signal } = controller;
  let rounds = 0;
  /** @type {number[]} */
  const pauses = [];
  const options = { resolve: loopback, signal, onRound: () => rounds++ };
  for (const intervalSeconds of [0, 9.9, Number.NaN, 86_401]) {
    await assert.rejects(watch(config, { ...options, intervalSeconds }), RangeError);
  }
  assert.equal(rounds, 0);
  await watch(config, {
    ...options,
    intervalSeconds: 10,
    sleep: async (ms) => {
      pauses.push(ms);
      if (pauses.length === 3) controller.abort();
    },
  });
  assert.equal(rounds, 3);
  assert.deepEqual(pauses, [10_000, 10_000, 10_000]);

  const during = new AbortController();
  setTimeout(() => during.abort(), 50);
  const slow = parseConfig({
    allowedHosts: [{ host: 'service.test', allowPrivate: true }],
    endpoints: [{ name: 'a', ...at('/hang') }],
  });
  await watch(slow, { ...options, signal: during.signal, intervalSeconds: 10 });
  assert.equal(rounds, 3, 'an interrupted round is not reported');
});
