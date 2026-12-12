# Threat Intelligence & IOC Engine

## IOC Normalization & Deduplication
- **IPv4 / IPv6:** Strips leading zeros (`010.0.0.1` -> `10.0.0.1`), strips ports, canonicalizes IPv6 lowercase RFC 5952, rejects loopback/multicast/unspecified, tags RFC1918 as `is_private=True`.
- **Domains & URLs:** Refangs `[.]` / `(.)` / `hxxp` / `[://]`, normalizes IDNA punycode, strips default ports (`:80`, `:443`), rejects `javascript:` / `data:` schemes, extracts child domain/IP IOCs.
- **Hashes & Emails:** Validates exact hex lengths (32/40/64), strips `sha256:` prefixes, flags empty-file SHA-256 (`EMPTY_FILE_HASH`), extracts email domain IOCs.
- **PostgreSQL Upsert:** Unique index `(normalized_value, type)` uses `ON CONFLICT DO UPDATE` to atomically increment `sighting_count` and update `last_seen`.

## External Collectors & Synthetic Fallback
- Configured via `MISP_URL`, `TAXII_URL`, `THREAT_FEED_URLS`. All outbound URLs pass `validate_safe_external_url` (blocks private/loopback/link-local/metadata/non-http(s) + disables redirects).
- When unconfigured or unreachable (timeout/5xx/malformed JSON), collectors return records flagged `is_synthetic=true` (`DEMO / SYNTHETIC`). The frontend preserves and displays this flag.
