import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { createServer as createTlsServer } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, test } from 'node:test';
import { fileURLToPath } from 'node:url';

const CLI = fileURLToPath(new URL('../bin/cli.js', import.meta.url));
const SECRET = 'SENTINELvalue';
const dir = mkdtempSync(join(tmpdir(), 'api-monitor-'));

/** @type {import('node:http').RequestListener} */
const listener = (request, response) => {
  response.writeHead(request.url?.startsWith('/down') ? 500 : 200).end('ok');
};
const server = createServer(listener);
server.listen(0, '127.0.0.1');
await once(server, 'listening');
/** @param {import('node:net').Server} target */
const portOf = (target) => /** @type {import('node:net').AddressInfo} */ (target.address()).port;
const port = portOf(server);
after(() => {
  server.close();
  rmSync(dir, { recursive: true });
});

/** @param {string} name @param {unknown} config */
const file = (name, config) => {
  const path = join(dir, name);
  writeFileSync(path, typeof config === 'string' ? config : JSON.stringify(config));
  return path;
};

/** @param {string} path @param {object} [extra] */
const configFor = (path, extra) => ({
  allowedHosts: [{ host: '127.0.0.1', allowPrivate: true }],
  endpoints: [{ name: 'local', url: `http://127.0.0.1:${port}${path}`, ...extra }],
});

/** The server runs in this process, so the command must run asynchronously. @param {string[]} args @param {NodeJS.ProcessEnv} [env] */
function start(args, env = {}) {
  const child = spawn(process.execPath, [CLI, ...args], {
    env: { ...process.env, ...env },
    timeout: 20_000,
  });
  const output = { stdout: '', stderr: '' };
  child.stdout.on('data', (chunk) => {
    output.stdout += chunk;
  });
  child.stderr.on('data', (chunk) => {
    output.stderr += chunk;
  });
  const done = once(child, 'close').then(([status]) => ({ ...output, status }));
  return { child, done };
}

test('check prints a summary and uses the exit code', async () => {
  const good = await start(['check', file('good.json', configFor('/up'))]).done;
  assert.equal(good.status, 0, good.stderr);
  assert.match(good.stdout, /^OK {3}local: GET http:\/\/127\.0\.0\.1:\d+\/up 200 [\d.]+ ms$/m);
  const bad = await start(['check', file('bad.json', configFor('/down')), '--json']).done;
  assert.equal(bad.status, 1);
  const round = JSON.parse(bad.stdout);
  assert.equal(round.healthy, false);
  assert.deepEqual(round.results[0].problems, ['expected status 2xx, got 500']);
});

test('blocks loopback unless the config allows it', async () => {
  const config = { ...configFor('/up'), allowedHosts: ['127.0.0.1', 'localhost'] };
  config.endpoints.push({ name: 'named', url: `http://localhost:${port}/up` });
  const { status, stdout } = await start(['check', file('blocked.json', config)]).done;
  assert.equal(status, 1);
  assert.equal(stdout.match(/blocked: the host has a loopback address/g)?.length, 2);
});

test('never prints header values or query strings', async () => {
  const headers = { Authorization: { env: 'MONITOR_TOKEN', scheme: 'Bearer' } };
  for (const path of ['/up', '/down']) {
    const config = file('secret.json', configFor(`${path}?key=${SECRET}`, { headers }));
    for (const args of [
      ['check', config],
      ['check', config, '--json'],
    ]) {
      const { stdout, stderr } = await start(args, { MONITOR_TOKEN: SECRET }).done;
      assert.match(stdout, /\?\[redacted\]/);
      assert.ok(!(stdout + stderr).includes(SECRET));
    }
  }
  const broken = file('broken.json', `{"url": "https://a.test/?${SECRET}`);
  const { status, stderr } = await start(['check', broken]).done;
  assert.equal(status, 2);
  assert.ok(!stderr.includes(SECRET));
});

test('ignores proxy settings in the environment', async () => {
  const env = { NODE_USE_ENV_PROXY: '1', HTTP_PROXY: 'http://127.0.0.1:1', NO_PROXY: '' };
  const { status, stdout } = await start(['check', file('p.json', configFor('/up'))], env).done;
  assert.equal(status, 0, stdout);
});

test('accepts a trusted certificate and rejects one for another name', async () => {
  const [key, cert] = [join(dir, 'key.pem'), join(dir, 'cert.pem')];
  const args = 'req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=test'.split(' ');
  args.push('-addext', 'subjectAltName=IP:127.0.0.1', '-keyout', key, '-out', cert);
  execFileSync('openssl', args, { stdio: 'pipe' });
  const secure = createTlsServer({ key: readFileSync(key), cert: readFileSync(cert) }, listener);
  secure.listen(0, '127.0.0.1');
  await once(secure, 'listening');
  const allowedHosts = ['127.0.0.1', 'localhost'].map((host) => ({ host, allowPrivate: true }));
  const config = file('tls.json', {
    allowedHosts,
    endpoints: ['127.0.0.1', 'localhost'].map((host) => ({
      name: host,
      url: `https://${host}:${portOf(secure)}/`,
    })),
  });
  const env = { NODE_EXTRA_CA_CERTS: cert, NODE_TLS_REJECT_UNAUTHORIZED: '0' };
  const { stdout } = await start(['check', config, '--json'], env).done;
  const untrusted = await start(['check', config, '--json'], {
    NODE_TLS_REJECT_UNAUTHORIZED: '0',
  }).done;
  secure.close();
  assert.equal(untrusted.status, 1);
  for (const { status, problems } of JSON.parse(untrusted.stdout).results) {
    assert.equal(status, undefined, 'no response is read over an unverified connection');
    assert.match(problems[0], /SELF_SIGNED/);
  }
  const [trusted, misnamed] = JSON.parse(stdout).results;
  assert.deepEqual(trusted.problems, []);
  assert.ok(trusted.timings.tlsMs >= trusted.timings.connectMs);
  assert.deepEqual(misnamed.problems, ['request failed (ERR_TLS_CERT_ALTNAME_INVALID)']);
});

test('watch stops cleanly on SIGINT', async () => {
  const { child, done } = start(['watch', file('w.json', configFor('/up')), '--json']);
  const begun = performance.now();
  await once(child.stdout, 'data');
  child.kill('SIGINT');
  const { status, stdout, stderr } = await done;
  assert.equal(status, 0);
  assert.equal(stderr, '');
  assert.equal(stdout.trim().split('\n').length, 1);
  assert.ok(performance.now() - begun < 10_000);
});

test('rejects unclear usage', async () => {
  const config = file('usage.json', configFor('/up'));
  for (const args of [
    [],
    ['check'],
    ['check', join(dir, 'missing.json')],
    ['check', config, '--interval', '10'],
    ['watch', config, '--interval', '9'],
    ['watch', config, '--interval', 'x'],
    ['check', config, '--insecure'],
  ]) {
    assert.equal((await start(args).done).status, 2, String(args));
  }
  assert.equal((await start(['--help']).done).status, 0);
});

test('rejects a config that is not UTF-8 instead of changing its text', async () => {
  const path = join(dir, 'latin1.json');
  const config = JSON.stringify(configFor('/up', { name: 'caf\u00e9' }));
  writeFileSync(path, Buffer.from(config, 'latin1'));
  const { status, stdout, stderr } = await start(['check', path]).done;
  assert.equal(status, 2);
  assert.equal(stdout, '');
  assert.equal(stderr, 'Error: Config is not valid UTF-8\n');
  assert.equal((await start(['check', file('bom.json', `\ufeff${config}`)]).done).status, 0);
});
