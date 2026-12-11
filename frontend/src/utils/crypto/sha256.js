/**
 * Local Web Crypto SHA-256 verification utility (§9.12).
 * Reads files in 64 KiB (65,536-byte) slices up to a safe in-browser cap,
 * then computes SHA-256 strictly locally via window.crypto.subtle.digest.
 */

export const CHUNK_SIZE_BYTES = 65536; // 64 KiB
export const MAX_BROWSER_HASH_BYTES = 200 * 1024 * 1024; // 200 MB

/**
 * Read a File/Blob in 64 KiB slices into an ArrayBuffer while reporting progress.
 * @param {Blob} file
 * @param {(progressPct: number) => void} [onProgress]
 * @returns {Promise<Uint8Array>}
 */
async function readFileChunked(file, onProgress) {
  const total = file.size;
  const output = new Uint8Array(total);
  let offset = 0;

  while (offset < total) {
    const end = Math.min(total, offset + CHUNK_SIZE_BYTES);
    const slice = file.slice(offset, end);
    const buf = await slice.arrayBuffer();
    output.set(new Uint8Array(buf), offset);
    offset = end;
    if (onProgress) {
      onProgress(Math.round((offset / Math.max(1, total)) * 80));
    }
  }
  return output;
}

/**
 * Compute SHA-256 hex digest of a local File/Blob in the browser.
 * @param {File|Blob} file
 * @param {(progressPct: number) => void} [onProgress]
 * @returns {Promise<{ sha256: string, size: number }>}
 */
export async function computeLocalSha256(file, onProgress) {
  if (!file) {
    throw new Error('No file provided for local SHA-256 verification.');
  }
  if (file.size > MAX_BROWSER_HASH_BYTES) {
    throw new Error(
      `File (${(file.size / (1024 * 1024)).toFixed(1)} MB) exceeds the 200 MB limit — file too large for in-browser hashing.`
    );
  }
  if (!globalThis.crypto?.subtle) {
    throw new Error('Web Crypto API (crypto.subtle) is unavailable in this context.');
  }

  const bytes = file.size === 0 ? new Uint8Array(0) : await readFileChunked(file, onProgress);
  const digestBuffer = await globalThis.crypto.subtle.digest('SHA-256', bytes);
  if (onProgress) onProgress(100);

  const hashArray = Array.from(new Uint8Array(digestBuffer));
  const sha256 = hashArray.map((b) => b.toString(16).padStart(2, '0')).join('');
  return { sha256, size: file.size };
}

/**
 * Constant-time-style string comparison for 64-char hex hashes.
 * @param {string} a
 * @param {string} b
 * @returns {boolean}
 */
export function constantTimeHashEqual(a, b) {
  const left = String(a || '').trim().toLowerCase();
  const right = String(b || '').trim().toLowerCase();
  if (!left || left.length !== right.length) return false;
  let diff = 0;
  for (let i = 0; i < left.length; i += 1) {
    diff |= left.charCodeAt(i) ^ right.charCodeAt(i);
  }
  return diff === 0;
}
