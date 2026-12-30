import { isIPv4, isIPv6 } from 'node:net';

/**
 * How an address may be used. `private` needs allowPrivate for the host, and `forbidden` is
 * never contacted.
 * @typedef {'public' | 'private' | 'forbidden'} Access
 * @typedef {{ access: Access, kind: string }} Classification
 */

/** @param {string} address */
const v4 = (address) => address.split('.').reduce((sum, part) => sum * 256 + Number(part), 0);

/**
 * Expands an IPv6 address to its eight 16-bit groups.
 * @param {string} address a valid address without a zone
 */
function v6(address) {
  const tail = address.slice(address.lastIndexOf(':') + 1);
  let text = address;
  if (tail.includes('.')) {
    const value = v4(tail);
    const high = Math.floor(value / 65536).toString(16);
    text = `${address.slice(0, -tail.length)}${high}:${(value % 65536).toString(16)}`;
  }
  const [head = '', rest] = text.split('::');
  /** @param {string} part */
  const groups = (part) => (part === '' ? [] : part.split(':').map((g) => Number.parseInt(g, 16)));
  const start = groups(head);
  const end = groups(rest ?? '');
  return [...start, ...Array(8 - start.length - end.length).fill(0), ...end];
}

/**
 * Metadata services hand out credentials to anything that can reach them. The two 169.254 blocks
 * hold those of AWS, Azure, Google Cloud, Oracle Cloud, DigitalOcean, ECS and EKS.
 * @type {[string, number][]}
 */
const METADATA_V4 = [
  ['169.254.169.0', 24],
  ['169.254.170.0', 24],
  ['169.254.0.23', 32], // Tencent Cloud
  ['169.254.42.42', 32], // Scaleway
  ['100.100.100.200', 32], // Alibaba Cloud
  ['168.63.129.16', 32], // Azure platform service, in otherwise public space
  ['192.0.0.192', 32], // Oracle Cloud, older images
];

/** @type {[string, number, Access, string][]} */
const SPECIAL_V4 = [
  ['0.0.0.0', 8, 'forbidden', 'unspecified'],
  ['10.0.0.0', 8, 'private', 'private'],
  ['100.64.0.0', 10, 'private', 'carrier-grade NAT'],
  ['127.0.0.0', 8, 'private', 'loopback'],
  ['169.254.0.0', 16, 'private', 'link-local'],
  ['172.16.0.0', 12, 'private', 'private'],
  ['192.0.0.0', 24, 'forbidden', 'reserved'],
  ['192.0.2.0', 24, 'forbidden', 'documentation'],
  ['192.88.99.0', 24, 'forbidden', '6to4 relay'],
  ['192.168.0.0', 16, 'private', 'private'],
  ['198.18.0.0', 15, 'forbidden', 'benchmarking'],
  ['198.51.100.0', 24, 'forbidden', 'documentation'],
  ['203.0.113.0', 24, 'forbidden', 'documentation'],
  ['224.0.0.0', 4, 'forbidden', 'multicast'],
  ['240.0.0.0', 4, 'forbidden', 'reserved'],
];

/** @type {[string, number, Access, string][]} */
const SPECIAL_V6 = [
  ['fd00:ec2::', 32, 'forbidden', 'cloud metadata'], // AWS
  ['fd20:ce::254', 128, 'forbidden', 'cloud metadata'], // Google Cloud
  ['::', 128, 'forbidden', 'unspecified'],
  ['::1', 128, 'private', 'loopback'],
  ['fc00::', 7, 'private', 'private'],
  ['fe80::', 10, 'private', 'link-local'],
  ['ff00::', 8, 'forbidden', 'multicast'],
  ['2001::', 23, 'forbidden', 'reserved'], // includes Teredo
  ['2001:db8::', 32, 'forbidden', 'documentation'],
  ['3fff::', 20, 'forbidden', 'documentation'],
  ['2000::', 3, 'public', 'public'],
];

/** IPv6 forms that carry an IPv4 address, starting at the given group. @type {[string, number, number, string][]} */
const EMBEDDED = [
  ['::ffff:0:0', 96, 6, 'IPv4-mapped'],
  ['64:ff9b::', 96, 6, 'NAT64'],
  ['2002::', 16, 1, '6to4'],
];

/** @param {number} value @param {string} base @param {number} bits */
function inV4(value, base, bits) {
  const size = 2 ** (32 - bits);
  return Math.floor(value / size) === Math.floor(v4(base) / size);
}

/** @param {number[]} groups @param {string} base @param {number} bits */
function inV6(groups, base, bits) {
  return v6(base).every((group, i) => {
    const shift = 16 - Math.min(Math.max(bits - i * 16, 0), 16);
    return group >> shift === (groups[i] ?? 0) >> shift;
  });
}

/** @param {number} value @returns {Classification} */
function classifyV4(value) {
  if (METADATA_V4.some(([base, bits]) => inV4(value, base, bits))) {
    return { access: 'forbidden', kind: 'cloud metadata' };
  }
  const special = SPECIAL_V4.find(([base, bits]) => inV4(value, base, bits));
  return special ? { access: special[2], kind: special[3] } : { access: 'public', kind: 'public' };
}

/**
 * Decides whether an IP address is on the public internet. Anything unrecognised is forbidden.
 * An IPv6 address that carries an IPv4 address is never public, since a translator may forward
 * it, and it is forbidden outright if the IPv4 address is.
 * @param {string} address
 * @returns {Classification}
 */
export function classifyAddress(address) {
  if (isIPv4(address)) return classifyV4(v4(address));
  if (!isIPv6(address)) return { access: 'forbidden', kind: 'invalid' };
  const groups = v6(address.split('%', 1)[0] ?? '');
  const embedded = EMBEDDED.find(([base, bits]) => inV6(groups, base, bits));
  if (embedded) {
    const [, , at, name] = embedded;
    const inner = classifyV4((groups[at] ?? 0) * 65536 + (groups[at + 1] ?? 0));
    return {
      access: inner.access === 'forbidden' ? 'forbidden' : 'private',
      kind: `${name} ${inner.kind}`,
    };
  }
  const special = SPECIAL_V6.find(([base, bits]) => inV6(groups, base, bits));
  return special
    ? { access: special[2], kind: special[3] }
    : { access: 'forbidden', kind: 'reserved' };
}
