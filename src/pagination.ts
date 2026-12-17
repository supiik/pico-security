/**
 * Cursor-based pagination helpers conforming to DEV-SOP-02.
 */

export const DEFAULT_PAGE_LIMIT = 20
export const MAX_PAGE_LIMIT = 100

export interface PaginationParams {
  limit: number
  cursor?: string
}

export interface PaginationMeta {
  limit: number
  nextCursor: string | null
  hasMore: boolean
}

export interface PaginationLinks {
  self: string
  next?: string
}

export interface PaginatedResponse<T> {
  data: T[]
  pagination: PaginationMeta
  links: PaginationLinks
}

const SAFE_CURSOR = /^[A-Za-z0-9_-]{1,512}$/

/**
 * Parses `limit` (1..100, default 20) and `cursor` from query parameters.
 */
export function parsePagination(query: Record<string, string | undefined> = {}): PaginationParams | { error: string } {
  let limit = DEFAULT_PAGE_LIMIT
  if (query.limit !== undefined && query.limit !== '') {
    if (!/^\d+$/.test(query.limit)) return { error: 'Query parameter "limit" must be an integer between 1 and 100.' }
    limit = Number(query.limit)
    if (limit < 1 || limit > MAX_PAGE_LIMIT) {
      return { error: 'Query parameter "limit" must be between 1 and 100.' }
    }
  }
  const cursor = query.cursor?.trim()
  if (cursor) {
    if (!SAFE_CURSOR.test(cursor)) return { error: 'Query parameter "cursor" is invalid.' }
    return { limit, cursor }
  }
  return { limit }
}

function toBase64Url(text: string): string {
  const bytes = new TextEncoder().encode(text)
  let binary = ''
  for (const b of bytes) binary += String.fromCharCode(b)
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '')
}

function fromBase64Url(encoded: string): string {
  const padded = encoded.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (encoded.length % 4)) % 4)
  const binary = atob(padded)
  const bytes = Uint8Array.from(binary, (c) => c.charCodeAt(0))
  return new TextDecoder().decode(bytes)
}

/**
 * Encodes a cursor payload into an opaque URL-safe base64url token.
 * Note: tokens are not signed or encrypted — never place PII or authorization data inside cursors.
 */
export function encodeCursor(payload: unknown): string {
  return toBase64Url(JSON.stringify(payload))
}

/**
 * Decodes an opaque cursor token, returning null if malformed.
 */
export function decodeCursor<T = unknown>(cursor: string): T | null {
  try {
    if (!SAFE_CURSOR.test(cursor)) return null
    return JSON.parse(fromBase64Url(cursor)) as T
  } catch {
    return null
  }
}

function buildUrl(basePath: string, params: Record<string, string | number | undefined>): string {
  const entries = Object.entries(params).filter(([, v]) => v !== undefined && v !== '')
  if (!entries.length) return basePath
  const qs = entries
    .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(String(v))}`)
    .join('&')
  return `${basePath}?${qs}`
}

/**
 * Wraps already-fetched page items with `pagination` metadata and HATEOAS-lite `links`.
 */
export function buildPaginatedResponse<T>(
  data: T[],
  nextCursor: string | null,
  limit: number,
  selfBasePath: string,
  extraQuery: Record<string, string | undefined> = {},
  currentCursor?: string,
): PaginatedResponse<T> {
  const self = buildUrl(selfBasePath, { ...extraQuery, limit, ...(currentCursor ? { cursor: currentCursor } : {}) })
  const next = nextCursor ? buildUrl(selfBasePath, { ...extraQuery, limit, cursor: nextCursor }) : undefined
  return {
    data,
    pagination: {
      limit,
      nextCursor,
      hasMore: nextCursor !== null,
    },
    links: {
      self,
      ...(next ? { next } : {}),
    },
  }
}

/**
 * Slices an in-memory array using offset-encoded opaque cursor pagination.
 */
export function paginateSlice<T>(
  items: readonly T[],
  params: PaginationParams,
  selfBasePath: string,
  extraQuery: Record<string, string | undefined> = {},
): PaginatedResponse<T> | { error: string } {
  let offset = 0
  if (params.cursor) {
    const decoded = decodeCursor<{ o?: unknown }>(params.cursor)
    if (!decoded || typeof decoded.o !== 'number' || !Number.isInteger(decoded.o) || decoded.o < 0) {
      return { error: 'Query parameter "cursor" is invalid.' }
    }
    offset = decoded.o
  }
  const slice = items.slice(offset, offset + params.limit)
  const nextOffset = offset + params.limit
  const nextCursor = nextOffset < items.length ? encodeCursor({ o: nextOffset }) : null
  return buildPaginatedResponse(slice, nextCursor, params.limit, selfBasePath, extraQuery, params.cursor)
}
