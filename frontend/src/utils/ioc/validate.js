import { refangIoc } from './defang';

const IPV4_REGEX = /^(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
const IPV6_REGEX = /^(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{1,4}$|^::1$|^::$/i;
const MD5_REGEX = /^[a-f0-9]{32}$/i;
const SHA1_REGEX = /^[a-f0-9]{40}$/i;
const SHA256_REGEX = /^[a-f0-9]{64}$/i;
const DOMAIN_REGEX = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;
const EMAIL_REGEX = /^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i;

/**
 * Check if IPv4 address belongs to RFC 1918, loopback, or link-local ranges.
 * @param {string} ip
 * @returns {boolean}
 */
export function isPrivateIpv4(ip) {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n))) return false;
  const [a, b] = parts;
  if (a === 10 || a === 127 || a === 0) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 169 && b === 254) return true;
  return false;
}

/**
 * Detect IOC type from a refanged string.
 * @param {string} value
 * @returns {'ipv4'|'ipv6'|'url'|'md5'|'sha1'|'sha256'|'email'|'domain'|null}
 */
export function detectIocType(value) {
  const s = String(value || '').trim();
  if (!s) return null;
  const strippedHash = s.replace(/^(?:md5|sha1|sha256):/i, '').trim();
  if (SHA256_REGEX.test(strippedHash)) return 'sha256';
  if (SHA1_REGEX.test(strippedHash)) return 'sha1';
  if (MD5_REGEX.test(strippedHash)) return 'md5';
  if (IPV4_REGEX.test(s.replace(/:\d+$/, ''))) return 'ipv4';
  if (/^https?:\/\//i.test(s)) return 'url';
  if (EMAIL_REGEX.test(s)) return 'email';
  if (IPV6_REGEX.test(s.replace(/^\[|\]$/g, ''))) return 'ipv6';
  if (DOMAIN_REGEX.test(s.replace(/\.$/, ''))) return 'domain';
  return null;
}

/**
 * Validate a candidate IOC string and return structured errors if invalid.
 * @param {string} raw
 * @param {string} [expectedType]
 * @returns {{ valid: boolean, detectedType: string|null, errors: string[] }}
 */
export function validateIoc(raw, expectedType) {
  const errors = [];
  const trimmed = String(raw || '').trim();
  if (!trimmed) {
    return { valid: false, detectedType: null, errors: ['IOC value is required'] };
  }
  const { refanged } = refangIoc(trimmed);
  const detectedType = detectIocType(refanged);

  if (!detectedType) {
    errors.push('Unrecognized or malformed IOC format (supported: IPv4, IPv6, Domain, URL, MD5, SHA-1, SHA-256, Email)');
  } else if (expectedType && expectedType !== detectedType) {
    errors.push(`Expected type "${expectedType}" but detected "${detectedType}"`);
  }

  if (detectedType === 'sha256' && /^0{64}$/.test(refanged.replace(/^sha256:/i, ''))) {
    errors.push('All-zero dummy SHA-256 hash rejected');
  }

  return { valid: errors.length === 0, detectedType, errors };
}
