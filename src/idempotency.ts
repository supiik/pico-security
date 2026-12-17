/**
 * Idempotency-Key header validation (UUID v4) and store abstraction per DEV-SOP-02.
 */

const UUID_V4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i

export interface IdempotencyRecord {
  key: string
  status: number
  body: unknown
  createdAt: string
}

export interface IdempotencyStore {
  get(key: string): Promise<IdempotencyRecord | undefined>
  put(record: IdempotencyRecord): Promise<void>
}

/**
 * Extracts and validates the `Idempotency-Key` header (UUID v4).
 * Returns `null` if absent, `'invalid'` if malformed, or the normalized lowercase UUID.
 */
export function parseIdempotencyKey(headers?: Record<string, string | undefined>): string | null | 'invalid' {
  if (!headers) return null
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === 'idempotency-key') {
      const trimmed = (v ?? '').trim()
      if (!trimmed) return null
      return UUID_V4.test(trimmed) ? trimmed.toLowerCase() : 'invalid'
    }
  }
  return null
}

/**
 * In-memory idempotency store for tests and mock servers.
 */
export class MemoryIdempotencyStore implements IdempotencyStore {
  private readonly items = new Map<string, IdempotencyRecord>()

  async get(key: string): Promise<IdempotencyRecord | undefined> {
    return this.items.get(key)
  }

  async put(record: IdempotencyRecord): Promise<void> {
    this.items.set(record.key, record)
  }
}
