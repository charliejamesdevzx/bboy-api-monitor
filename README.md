# bboy-api-monitor

Check that your API endpoints are up, answer in time and return what you expect. It runs once for scripts and CI, or repeatedly in a terminal. There are no runtime dependencies, and it contacts nothing except the endpoints you list and your DNS resolver.

Only monitor endpoints that you own or are authorised to monitor. Every host must be listed in the config, and the tool sends only GET and HEAD requests.

## Install

Requires Node.js 22 or later.

```bash
npm install --global github:charliejamesdevzx/bboy-api-monitor#v1.0.1
```

## Command line

```bash
bboy-api-monitor check monitor.json
bboy-api-monitor check monitor.json --json
bboy-api-monitor watch monitor.json --interval 60
```

With this config and a small local server:

```json
{
  "allowedHosts": [{ "host": "localhost", "allowPrivate": true }, "127.0.0.1"],
  "endpoints": [
    {
      "name": "health",
      "url": "http://localhost:3000/health?verbose=1",
      "maxLatencyMs": 500,
      "bodyIncludes": "\"ok\""
    },
    { "name": "old path", "url": "http://localhost:3000/old" },
    { "name": "not permitted", "url": "http://127.0.0.1:3000/health" }
  ]
}
```

`check` prints:

```text
2026-12-30T07:58:29.629Z
OK   health: GET http://localhost:3000/health?[redacted] 200 16.2 ms
FAIL old path: GET http://localhost:3000/old 301 14.4 ms
     expected status 2xx, got 301; redirects are not followed
     redirects to http://localhost:3000/health?[redacted]
FAIL not permitted: GET http://127.0.0.1:3000/health 0.4 ms
     blocked: the host has a loopback address and allowPrivate is not set
```

`watch` repeats the checks, pausing for `--interval` seconds (at least 10, 60 by default) after each round, until you press Ctrl+C. `--json` prints one line per round and adds the time at which the lookup, connection, TLS handshake and first byte were complete, in milliseconds from the start of the check.

Exit codes are `0` when everything is healthy or `watch` is stopped, `1` when `check` finds something unhealthy, and `2` for a usage or config error.

## Config

`allowedHosts` lists exact host names or addresses, without wildcards or ports. Subdomains are separate hosts. `concurrency` sets how many endpoints are checked at once, from 1 to 10 (default 4). There can be up to 100 `endpoints`:

| Property         | Meaning                                                                      |
| ---------------- | ---------------------------------------------------------------------------- |
| `name`           | Unique label for the output                                                  |
| `url`            | An `https` or `http` URL on an allowed host, without a user name or password |
| `method`         | `GET` (default) or `HEAD`                                                    |
| `headers`        | See below                                                                    |
| `expectedStatus` | A status or list of statuses (default: any 2xx)                              |
| `maxLatencyMs`   | Longest acceptable total time, including the lookup and body                 |
| `bodyIncludes`   | Text the body must contain, compared as UTF-8 bytes                          |
| `timeoutMs`      | Limit for the whole check, up to 60000 (default 10000)                       |
| `maxBodyBytes`   | How much of the body to read, up to 10000000 (default 1000000)               |

Secrets do not belong in the config. A header takes its value from an environment variable, with an optional `scheme` of `Bearer` or `Basic`:

```json
{
  "headers": {
    "Accept": "application/json",
    "Authorization": { "env": "API_TOKEN", "scheme": "Bearer" }
  }
}
```

Only `Accept`, `Accept-Language`, `Cache-Control` and `User-Agent` can be written out directly. Headers from the environment need an `https` URL, unless the host has `allowPrivate`.

## Library

```js
import { readFile } from 'node:fs/promises';
import { parseConfig, runChecks } from 'bboy-api-monitor';

const config = parseConfig(await readFile('monitor.json', 'utf8'));
const { healthy, results } = await runChecks(config);
```

`watch`, `checkEndpoint` and `classifyAddress` are also exported.

## Limits and security

These safeguards against server-side request forgery cannot be switched off, except where noted:

- The host is looked up once, every address is checked, and the connection goes only to a checked address. If any address is not acceptable, no request is sent.
- Loopback, private, link-local and carrier-grade NAT addresses, and IPv6 addresses that carry an IPv4 address, are blocked unless that host has `"allowPrivate": true`.
- Known cloud metadata addresses, and multicast, unspecified, documentation and other reserved ranges, are always blocked. The metadata list covers common providers, but cannot cover every one, so take care with `allowPrivate`.
- Redirects are reported, never followed. TLS certificates are always verified. Proxy settings in the environment are ignored.

Other limits:

- On an IPv6-only network that uses NAT64, public IPv4 hosts appear as translated addresses and are blocked unless `allowPrivate` is set.
- Header values, query strings, and response bodies are never printed. Names, hosts, ports and paths are, so do not put secrets in a path.
- Anyone who can edit the config can choose where requests go and which environment variables are sent, so treat it as trusted input.
- Compressed responses are not decoded. The tool asks for an uncompressed body, and reports a problem if it cannot check `bodyIncludes`.
- Each result is one attempt from one place, without retries, history or alerts.

See [SECURITY.md](SECURITY.md) to report a vulnerability and [CONTRIBUTING.md](CONTRIBUTING.md) to contribute.

## License

[MIT](LICENSE)
