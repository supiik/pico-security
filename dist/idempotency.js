/**
 * Idempotency-Key header validation (UUID v4) and store abstraction per DEV-SOP-02.
 */
const UUID_V4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
/**
 * Extracts and validates the `Idempotency-Key` header (UUID v4).
 * Returns `null` if absent, `'invalid'` if malformed, or the normalized lowercase UUID.
 */
export function parseIdempotencyKey(headers) {
    if (!headers)
        return null;
    for (const [k, v] of Object.entries(headers)) {
        if (k.toLowerCase() === 'idempotency-key') {
            const trimmed = (v ?? '').trim();
            if (!trimmed)
                return null;
            return UUID_V4.test(trimmed) ? trimmed.toLowerCase() : 'invalid';
        }
    }
    return null;
}
/**
 * In-memory idempotency store for tests and mock servers (unbounded; do not use for long-lived prod).
 * Note: `body` may contain response payloads; avoid storing unnecessary PII.
 */
export class MemoryIdempotencyStore {
    items = new Map();
    async get(key) {
        return this.items.get(key);
    }
    async put(record) {
        this.items.set(record.key, record);
    }
    async putIfAbsent(record) {
        if (this.items.has(record.key))
            return false;
        this.items.set(record.key, record);
        return true;
    }
}
