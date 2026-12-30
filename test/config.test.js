import assert from 'node:assert/strict';
import { test } from 'node:test';
import { ConfigError, classifyAddress, parseConfig, redactUrl } from '../src/index.js';

test('classifies IPv4 addresses, including the edges of each range', () => {
  const table = {
    public: ['1.1.1.1', '8.8.8.8', '9.255.255.255', '11.0.0.0', '100.63.255.255', '100.128.0.0'],
    private: [
      '10.0.0.0',
      '10.255.255.255',
      '100.64.0.0',
      '100.127.255.255',
      '127.0.0.1',
      '127.255.255.255',
      '169.254.1.1',
      '172.16.0.0',
      '172.31.255.255',
      '192.168.0.1',
    ],
    forbidden: [
      '0.0.0.0',
      '0.1.2.3',
      '169.254.169.254',
      '169.254.170.2',
      '169.254.170.23',
      '100.100.100.200',
      '168.63.129.16',
      '192.0.0.1',
      '192.0.2.1',
      '192.88.99.1',
      '198.18.0.1',
      '198.19.255.255',
      '198.51.100.1',
      '203.0.113.1',
      '224.0.0.1',
      '239.255.255.255',
      '240.0.0.1',
      '255.255.255.255',
    ],
  };
  table.public.push('126.255.255.255', '128.0.0.0', '172.15.255.255', '172.32.0.0', '198.20.0.0');
  table.public.push('192.167.255.255', '192.169.0.0', '223.255.255.255', '168.63.129.17');
  for (const [access, addresses] of Object.entries(table)) {
    for (const address of addresses) {
      assert.equal(classifyAddress(address).access, access, address);
    }
  }
});

test('classifies IPv6 addresses, including those that carry IPv4', () => {
  const table = {
    public: ['2606:4700:4700::1111', '2001:4860:4860::8888', '2a00::1', '2001:200::1'],
    private: [
      '::1',
      '0:0:0:0:0:0:0:1',
      'fc00::1',
      'fdff:ffff::1',
      'fe80::1',
      'fe80::1%lo0',
      'febf::1',
      '::ffff:127.0.0.1',
      '::ffff:7f00:1',
      '::FFFF:10.0.0.1',
      '::ffff:8.8.8.8',
      '64:ff9b::8.8.8.8',
      '64:ff9b::a00:1',
      '2002:7f00:1::',
      '2002:808:808::1',
    ],
    forbidden: [
      '::',
      '::7f00:1',
      '::127.0.0.1',
      'fd00:ec2::254',
      'fd20:ce::254',
      '::ffff:169.254.169.254',
      '::ffff:a9fe:a9fe',
      '64:ff9b::169.254.169.254',
      '2002:a9fe:a9fe::1',
      '::ffff:0.0.0.0',
      '64:ff9b:1::1',
      'fec0::1',
      'ff02::1',
      '2001::1',
      '2001:1ff::1',
      '2001:db8::1',
      '3fff::1',
      '100::1',
      '4000::1',
    ],
  };
  for (const [access, addresses] of Object.entries(table)) {
    for (const address of addresses) {
      assert.equal(classifyAddress(address).access, access, address);
    }
  }
});

test('forbids anything that is not an address', () => {
  for (const text of [
    '',
    'localhost',
    '1.2.3',
    '127.1',
    '0x7f.0.0.1',
    '1.1.1.1 ',
    '[::1]',
    ':::',
  ]) {
    assert.equal(classifyAddress(text).access, 'forbidden', text);
  }
});

const SECRET = 'SENTINELvalue';

/** @param {object} endpoint @param {unknown[]} [allowedHosts] */
const configOf = (endpoint, allowedHosts = ['api.example.com']) => ({
  allowedHosts,
  endpoints: [{ name: 'api', url: 'https://api.example.com/', ...endpoint }],
});

/** @param {unknown} config @param {NodeJS.ProcessEnv} [env] */
function errorOf(config, env = {}) {
  try {
    parseConfig(config, env);
  } catch (error) {
    assert.ok(error instanceof ConfigError, String(error));
    assert.ok(!error.message.includes('SENTINEL'), error.message);
    return error.message;
  }
  return assert.fail(`accepted ${JSON.stringify(config)}`);
}

test('requires an exact match with an allowed host', () => {
  /** @param {string} url @param {unknown[]} [hosts] */
  const accepted = (url, hosts) => parseConfig(configOf({ url }, hosts), {}).endpoints.length === 1;
  assert.ok(accepted('https://API.example.com:8443/x?y#z'));
  assert.ok(accepted('https://bücher.example/', ['xn--bcher-kva.example']));
  assert.ok(accepted('https://xn--bcher-kva.example/', ['bücher.example']));
  assert.ok(accepted('https://[2606:4700:4700::1111]/', ['2606:4700:4700:0::1111']));
  for (const url of [
    'https://example.com/',
    'https://sub.api.example.com/',
    'https://api.example.com.evil.test/',
    'https://api.example.com./',
    'https://api.example.com%2eevil.test/',
    'https://evil.test/#api.example.com',
    'https://evil.test\\@api.example.com/',
    'http://2130706433/',
  ]) {
    assert.match(errorOf(configOf({ url })), /not in allowedHosts|not a valid URL/, url);
  }
  // Alternative spellings of an address are normalised before the comparison.
  assert.ok(accepted('http://0x7f.1/', [{ host: '127.0.0.1', allowPrivate: true }]));
});

test('rejects unsafe URLs and hosts', () => {
  assert.match(errorOf(configOf({ url: 'ftp://api.example.com/' })), /https or http/);
  assert.match(errorOf(configOf({ url: 'file:///etc/passwd' })), /https or http/);
  assert.match(errorOf(configOf({ url: `https://u:${SECRET}@api.example.com/` })), /user name/);
  assert.match(errorOf(configOf({ url: `${SECRET}` })), /not a valid URL/);
  for (const host of ['*', '*.example.com', '', 'a/b', 'https://a.com', 'a:80', 'u@a', 1, null]) {
    errorOf(configOf({}, [host]));
  }
  errorOf(configOf({}, []));
  errorOf(configOf({}, ['api.example.com', 'API.example.com']));
  errorOf(configOf({}, [{ host: 'api.example.com', allowPrivate: 'yes' }]));
  errorOf(configOf({}, [{ host: 'api.example.com', allowprivate: true }]));
  errorOf({ endpoints: [{ name: 'a', url: 'https://api.example.com' }] });
});

test('rejects invalid settings without quoting them', () => {
  const invalid = [
    { method: 'POST' },
    { method: 'get' },
    { name: '' },
    { name: 'a\u001b[31m' },
    { name: 'a\nb' },
    { timeoutMs: 0 },
    { timeoutMs: 60_001 },
    { timeoutMs: null, maxLatencyMs: 0 },
    { maxBodyBytes: 10_000_001 },
    { expectedStatus: [] },
    { expectedStatus: '200' },
    { expectedStatus: 101 },
    { bodyIncludes: '' },
    { bodyIncludes: 'x', method: 'HEAD' },
    { [SECRET]: 1 },
    { followRedirects: true },
    { rejectUnauthorized: false },
  ];
  for (const endpoint of invalid) errorOf(configOf(endpoint));
  errorOf(`{"${SECRET}`);
  errorOf('[]');
  errorOf({ ...configOf({}), concurrency: 11 });
  errorOf({ ...configOf({}), [SECRET]: true });
  const twin = { name: 'same', url: 'https://api.example.com/' };
  errorOf({ allowedHosts: ['api.example.com'], endpoints: [twin, twin] });
  errorOf({ allowedHosts: ['api.example.com'], endpoints: Array(101).fill(twin) });
});

test('takes sensitive headers only from the environment', () => {
  const env = { TOKEN: SECRET, BAD: `${SECRET}\r\nX-Injected: 1`, EMPTY: '' };
  /** @param {object} headers */
  const headersOf = (headers) => parseConfig(configOf({ headers }), env).endpoints[0]?.headers;
  assert.deepEqual(
    { ...headersOf({ Authorization: { env: 'TOKEN', scheme: 'Bearer' }, Accept: 'text/plain' }) },
    { authorization: `Bearer ${SECRET}`, accept: 'text/plain' },
  );
  assert.deepEqual({ ...headersOf({ 'X-Api-Key': { env: 'TOKEN' } }) }, { 'x-api-key': SECRET });
  for (const headers of [
    { Authorization: SECRET },
    { 'X-Api-Key': SECRET },
    { Cookie: SECRET },
    { Authorization: { env: 'MISSING' } },
    { Authorization: { env: 'EMPTY' } },
    { Authorization: { env: 'toString' } },
    { Authorization: { env: SECRET } },
    { Authorization: { env: 'BAD' } },
    { Authorization: { env: 'TOKEN', scheme: SECRET } },
    { Authorization: { value: SECRET } },
    { Accept: 'a\r\nb' },
    { 'bad name': { env: 'TOKEN' } },
    { Host: { env: 'TOKEN' } },
    { 'Transfer-Encoding': { env: 'TOKEN' } },
    { 'Proxy-Authorization': { env: 'TOKEN' } },
    { Accept: 'a', accept: 'b' },
    [SECRET],
  ]) {
    errorOf(configOf({ headers }), env);
  }
  const plain = { url: 'http://api.example.com/', headers: { 'x-key': { env: 'TOKEN' } } };
  assert.match(errorOf(configOf(plain), env), /need an https url/);
  assert.equal(/** @type {any} */ ({}).env, undefined);
});

test('redacts URLs', () => {
  /** @param {string} url */
  const shown = (url) => redactUrl(new URL(url));
  assert.equal(
    shown(`https://u:${SECRET}@a.com/p?k=${SECRET}#${SECRET}`),
    'https://a.com/p?[redacted]',
  );
  assert.equal(shown('http://a.com:81/p'), 'http://a.com:81/p');
  assert.equal(shown(`data:${SECRET}`), 'data:[redacted]');
});
