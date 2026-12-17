import { describe, expect, it } from 'vitest'
import { PROBLEM_CONTENT_TYPE, extractTraceId, problemDetail, problemHttpResult } from '../src/problem.ts'
import { decodeCursor, encodeCursor, paginateSlice, parsePagination } from '../src/pagination.ts'
import { MemoryIdempotencyStore, parseIdempotencyKey } from '../src/idempotency.ts'
import { parseCustomerSearchInput } from '../src/contract.ts'

describe('problem', () => {
  it('builds RFC 9457 ProblemDetail with traceId and errors', () => {
    const pd = problemDetail(422, 'Validation failed', {
      instance: '/v1/customers',
      traceId: 'abc123',
      errors: [{ field: 'limit', code: 'out_of_range', message: 'Must be <= 100' }],
    })
    expect(pd.type).toBe('https://api.pico-aquatic.sk/problems/validation-error')
    expect(pd.title).toBe('Unprocessable Content')
    expect(pd.status).toBe(422)
    expect(pd.traceId).toBe('abc123')
    expect(pd.errors).toHaveLength(1)
  })

  it('builds HttpResult with application/problem+json', () => {
    const res = problemHttpResult(404, 'Not found', { traceId: 't-1' })
    expect(res.statusCode).toBe(404)
    expect(res.headers['content-type']).toBe(PROBLEM_CONTENT_TYPE)
    expect(JSON.parse(res.body).traceId).toBe('t-1')
  })

  it('extracts traceId from traceparent, x-amzn-trace-id, or requestId', () => {
    expect(extractTraceId({ traceparent: '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01' })).toBe(
      '4bf92f3577b34da6a3ce929d0e0e4736',
    )
    expect(extractTraceId({ 'X-Amzn-Trace-Id': 'Root=1-5e1b4151-5ac6c58f5ac6c58f5ac6c58f' })).toBe(
      '5e1b41515ac6c58f5ac6c58f5ac6c58f',
    )
    expect(extractTraceId({ traceparent: '00-00000000000000000000000000000000-00f067aa0ba902b7-01' }, 'fallback')).toBe('fallback')
    expect(extractTraceId({}, 'req-42')).toBe('req-42')
  })
})

describe('pagination', () => {
  it('parses defaults and validates limit bounds', () => {
    expect(parsePagination({})).toEqual({ limit: 20 })
    expect(parsePagination({ limit: '50' })).toEqual({ limit: 50 })
    expect(parsePagination({ limit: '101' })).toHaveProperty('error')
    expect(parsePagination({ limit: '0' })).toHaveProperty('error')
    expect(parsePagination({ limit: 'abc' })).toHaveProperty('error')
    expect(parsePagination({ cursor: 'bad cursor!' })).toHaveProperty('error')
  })

  it('encodes/decodes cursors and paginates slices with HATEOAS-lite links', () => {
    const cursor = encodeCursor({ o: 2 })
    expect(decodeCursor(cursor)).toEqual({ o: 2 })

    const items = ['a', 'b', 'c', 'd', 'e']
    const page1 = paginateSlice(items, { limit: 2 }, '/v1/items')
    expect('error' in page1).toBe(false)
    if (!('error' in page1)) {
      expect(page1.data).toEqual(['a', 'b'])
      expect(page1.pagination.hasMore).toBe(true)
      expect(page1.links.self).toBe('/v1/items?limit=2')
      expect(page1.links.next).toContain('cursor=')

      const page2 = paginateSlice(items, { limit: 2, cursor: page1.pagination.nextCursor! }, '/v1/items')
      if (!('error' in page2)) {
        expect(page2.data).toEqual(['c', 'd'])
        expect(page2.pagination.hasMore).toBe(true)
      }
    }
  })
})

describe('idempotency', () => {
  it('validates UUID v4 Idempotency-Key case-insensitively', () => {
    expect(parseIdempotencyKey({})).toBeNull()
    expect(parseIdempotencyKey({ 'Idempotency-Key': 'not-a-uuid' })).toBe('invalid')
    expect(parseIdempotencyKey({ 'Idempotency-Key': '550E8400-E29B-41D4-A716-446655440000' })).toBe(
      '550e8400-e29b-41d4-a716-446655440000',
    )
  })

  it('stores, reserves atomically with putIfAbsent, and retrieves idempotency records', async () => {
    const store = new MemoryIdempotencyStore()
    const rec = { key: 'k1', status: 201, body: { id: '1' }, hash: 'h1', createdAt: '2026-12-17T00:00:00Z' }
    expect(await store.putIfAbsent(rec)).toBe(true)
    expect(await store.putIfAbsent(rec)).toBe(false)
    expect(await store.get('k1')).toMatchObject({ status: 201, body: { id: '1' }, hash: 'h1' })
  })
})

describe('parseCustomerSearchInput', () => {
  it('normalizes valid email and rejects invalid or overlong', () => {
    expect(parseCustomerSearchInput({ email: ' User@Example.SK ' })).toEqual({ email: 'user@example.sk' })
    expect(typeof parseCustomerSearchInput({ email: 'bad' })).toBe('string')
    expect(typeof parseCustomerSearchInput({ email: `${'a'.repeat(250)}@b.sk` })).toBe('string')
  })
})
