import { afterEach, describe, expect, it, vi } from 'vitest'
import { decodeJwt } from '../src/oidc.ts'
import { claimGroups, installMockFetch, mockToken } from '../src/mock.ts'

const role = { id: 'sa', label: 'Superadmin', email: 'peter@example.sk', groups: ['superadmin'], claims: { 'custom:customer': 'C-0001' } }

describe('ukážkové dáta (mock)', () => {
  const realFetch = globalThis.fetch
  afterEach(() => {
    globalThis.fetch = realFetch
    vi.unstubAllGlobals()
  })

  it('token nesie nároky účtu a nie je podpísaný', () => {
    const t = mockToken(role)
    expect(t.endsWith('.')).toBe(true)
    const c = decodeJwt(t)
    expect(c).toMatchObject({ email: 'peter@example.sk', sub: 'mock-sa', 'custom:customer': 'C-0001' })
    expect(claimGroups(c)).toEqual(['superadmin'])
  })

  it('fetch na ukážkový pôvod vybaví funkcia, ostatné idú do siete', async () => {
    vi.stubGlobal('location', { href: 'http://localhost:5174/' })
    const net = vi.fn(async () => new Response('net'))
    globalThis.fetch = net as unknown as typeof fetch
    installMockFetch({
      'https://crm.mock': (r) => (r.path === '/crm/x' ? { status: 201, body: { method: r.method, q: r.query.get('a'), body: r.body, groups: claimGroups(r.claims) } } : null),
    }, { delayMs: 0 })
    const r = await fetch('https://crm.mock/crm/x?a=1', { method: 'post', headers: { authorization: `Bearer ${mockToken(role)}` }, body: '{"n":1}' })
    expect(r.status).toBe(201)
    expect(await r.json()).toEqual({ method: 'POST', q: '1', body: { n: 1 }, groups: ['superadmin'] })
    expect((await fetch('https://crm.mock/nic')).status).toBe(404)
    expect(await (await fetch('https://api.example/x')).text()).toBe('net')
    expect(net).toHaveBeenCalledTimes(1)
  })
})

describe('lambdaRoute', () => {
  it('prevedie požiadavku na udalosť HTTP API a odpoveď späť; bez tokenu 401', async () => {
    const { lambdaRoute: route } = await import('../src/mock.ts')
    const h = route(async (e) => ({ statusCode: 200, body: JSON.stringify({ path: e.rawPath, q: e.queryStringParameters, b: e.body, g: e.requestContext.authorizer.jwt.claims['cognito:groups'], m: e.requestContext.http.method }) }))
    const claims = decodeJwt(mockToken(role))
    const r = await h({ method: 'PUT', path: '/x', query: new URLSearchParams('a=1'), body: { n: 1 }, claims })
    expect(r).toEqual({ status: 200, body: { path: '/x', q: { a: '1' }, b: '{"n":1}', g: '[superadmin]', m: 'PUT' } })
    expect(await h({ method: 'GET', path: '/x', query: new URLSearchParams(), body: null, claims: null })).toMatchObject({ status: 401 })
  })
})

describe('memoryDocumentClient', () => {
  class PutCommand { constructor(public input: object) {} }
  class GetCommand { constructor(public input: object) {} }
  class QueryCommand { constructor(public input: object) {} }
  it('Put s podmienkou verzie, Get, Query cez index', async () => {
    const { memoryDocumentClient } = await import('../src/mock.ts')
    const db = memoryDocumentClient((t) => (t === 'orgs' ? ['id'] : ['pk', 'sk']))
    await db.send(new PutCommand({ TableName: 'orgs', Item: { id: 1n, slug: 'a', version: 1 }, ConditionExpression: 'attribute_not_exists(id)' }) as never)
    await expect(db.send(new PutCommand({ TableName: 'orgs', Item: { id: 1n, slug: 'b' }, ConditionExpression: 'attribute_not_exists(id)' }) as never)).rejects.toMatchObject({ name: 'ConditionalCheckFailedException' })
    await db.send(new PutCommand({ TableName: 'orgs', Item: { id: 1n, slug: 'c', version: 2 }, ConditionExpression: '#v = :e', ExpressionAttributeNames: { '#v': 'version' }, ExpressionAttributeValues: { ':e': 1 } }) as never)
    expect(await db.send(new GetCommand({ TableName: 'orgs', Key: { id: 1n } }) as never)).toEqual({ Item: { id: 1n, slug: 'c', version: 2 } })
    expect(await db.send(new QueryCommand({ TableName: 'orgs', IndexName: 'bySlug', KeyConditionExpression: 'slug = :s', ExpressionAttributeValues: { ':s': 'c' } }) as never)).toMatchObject({ Items: [{ id: 1n }] })
  })
})
