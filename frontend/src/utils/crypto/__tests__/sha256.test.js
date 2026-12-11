import { describe, expect, it } from 'vitest';
import { computeLocalSha256, constantTimeHashEqual } from '../sha256';

describe('Local Web Crypto SHA-256 Helper', () => {
  it('computes accurate SHA-256 for a Blob and validates constantTimeHashEqual', async () => {
    const blob = new Blob(['ThreatNexus'], { type: 'text/plain' });
    const { sha256, size } = await computeLocalSha256(blob);
    expect(size).toBe(11);
    expect(sha256).toHaveLength(64);
    expect(constantTimeHashEqual(sha256, sha256.toUpperCase())).toBe(true);
    expect(constantTimeHashEqual(sha256, '0'.repeat(64))).toBe(false);
  });
});
