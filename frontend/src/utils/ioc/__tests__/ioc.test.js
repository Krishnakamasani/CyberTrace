import { describe, expect, it } from 'vitest';
import { normalizeIoc, validateIoc } from '../index';

describe('IOC Normalization and Validation', () => {
  it('refangs and normalizes obfuscated URLs, domains, IPs, and hashes', () => {
    const urlRes = normalizeIoc('hxxps://Evil[.]Example:443/beacon');
    expect(urlRes.valid).toBe(true);
    expect(urlRes.type).toBe('url');
    expect(urlRes.normalizedValue).toBe('https://evil.example/beacon');

    const ipRes = normalizeIoc('185.234.72.19:443');
    expect(ipRes.valid).toBe(true);
    expect(ipRes.type).toBe('ipv4');
    expect(ipRes.normalizedValue).toBe('185.234.72.19');
    expect(ipRes.isPrivate).toBe(false);

    const privIp = normalizeIoc('10.20.1.45');
    expect(privIp.isPrivate).toBe(true);

    const hashRes = normalizeIoc('SHA256:not-a-valid-hex-digest');
    expect(hashRes.valid).toBe(false);
  });

  it('normalizes uppercase SHA256 prefixes and rejects dummy all-zero hashes', () => {
    const validSha = normalizeIoc(`SHA256:${'A'.repeat(64)}`);
    expect(validSha.valid).toBe(true);
    expect(validSha.type).toBe('sha256');
    expect(validSha.normalizedValue).toBe('a'.repeat(64));

    const zeroSha = validateIoc('0'.repeat(64));
    expect(zeroSha.valid).toBe(false);
  });
});
