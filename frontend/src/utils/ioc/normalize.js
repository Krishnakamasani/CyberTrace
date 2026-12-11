import { refangIoc } from './defang';
import { detectIocType, isPrivateIpv4, validateIoc } from './validate';

/**
 * Normalize an IOC string and return canonical value + explicit normalization steps.
 * @param {string} raw
 * @param {string} [explicitType]
 * @returns {{
 *   valid: boolean,
 *   raw: string,
 *   normalizedValue: string,
 *   type: string|null,
 *   isPrivate: boolean,
 *   steps: string[],
 *   errors: string[]
 * }}
 */
export function normalizeIoc(raw, explicitType) {
  const input = String(raw || '').trim();
  const { refanged, steps } = refangIoc(input);
  const validation = validateIoc(input, explicitType);
  const type = validation.detectedType;

  if (!validation.valid || !type) {
    return {
      valid: false,
      raw: input,
      normalizedValue: refanged,
      type,
      isPrivate: false,
      steps,
      errors: validation.errors,
    };
  }

  let normalizedValue = refanged;
  let isPrivate = false;

  if (type === 'ipv4') {
    const portMatch = refanged.match(/^(.+):(\d+)$/);
    if (portMatch) {
      normalizedValue = portMatch[1];
      steps.push(`Stripped transport port :${portMatch[2]}`);
    }
    normalizedValue = normalizedValue
      .split('.')
      .map((seg) => String(Number(seg)))
      .join('.');
    isPrivate = isPrivateIpv4(normalizedValue);
    if (isPrivate) steps.push('Flagged RFC 1918 / reserved internal IPv4 range');
    steps.push('Validated canonical dotted-quad IPv4');
  } else if (type === 'ipv6') {
    normalizedValue = refanged.replace(/^\[|\]$/g, '').toLowerCase();
    isPrivate = normalizedValue === '::1' || normalizedValue.startsWith('fe80:') || normalizedValue.startsWith('fc') || normalizedValue.startsWith('fd');
    steps.push('Lowercased IPv6 and stripped brackets');
  } else if (type === 'domain') {
    normalizedValue = refanged.replace(/\.$/, '').toLowerCase();
    steps.push('Lowercased domain and removed trailing root dot');
  } else if (type === 'url') {
    try {
      const parsed = new URL(refanged);
      parsed.protocol = parsed.protocol.toLowerCase();
      parsed.hostname = parsed.hostname.toLowerCase();
      if ((parsed.protocol === 'http:' && parsed.port === '80') || (parsed.protocol === 'https:' && parsed.port === '443')) {
        parsed.port = '';
        steps.push('Removed default scheme port');
      }
      normalizedValue = parsed.toString();
      steps.push('Canonicalized URL scheme, host, and path');
    } catch {
      normalizedValue = refanged;
    }
  } else if (type === 'md5' || type === 'sha1' || type === 'sha256') {
    normalizedValue = refanged.replace(/^(?:md5|sha1|sha256):/i, '').toLowerCase();
    steps.push(`Lowercased ${type.toUpperCase()} digest and removed algorithm prefix`);
  } else if (type === 'email') {
    const [local, domain] = refanged.split('@');
    normalizedValue = `${local}@${(domain || '').toLowerCase()}`;
    steps.push('Lowercased email domain component');
  }

  return {
    valid: true,
    raw: input,
    normalizedValue,
    type: detectIocType(normalizedValue) || type,
    isPrivate,
    steps,
    errors: [],
  };
}
