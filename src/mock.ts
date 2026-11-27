// Režim ukážkových dát (pico-mock) – LEN pre lokálny vývoj (`npm run dev:mock`), nikdy do produkčného buildu.
// Aplikácia ho zapína len pri `import.meta.env.VITE_MOCK` (vite --mode mock + .env.mock); produkčný build ho vynechá
// (balík má sideEffects: false) a test v aplikácii overí, že v dist/ nie je reťazec „pico-mock“.
//  - makeMockOidc: rovnaké rozhranie ako makeOidc, ale bez prihlasovacej stránky – „prihlásený“ je zvolený ukážkový účet
//  - installMockFetch: odpovede na vymyslené adresy (https://*.mock) z funkcií v prehliadači; ostatné požiadavky idú ďalej
// Token je nepodpísaný JWT s nárokmi účtu (email, sub, cognito:groups) – skutočný server by ho nikdy neprijal.

import { decodeJwt } from './oidc.ts'
import type { Oidc, Session } from './oidc.ts'

export const MOCK_MARKER = 'pico-mock'

/** ukážkový účet na výber v prepínači */
export interface MockRole {
  id: string
  label: string
  email: string
  groups: string[]
  /** ďalšie nároky do tokenu, napr. custom:customer */
  claims?: Record<string, string>
}

const b64 = (o: unknown) => btoa(unescape(encodeURIComponent(JSON.stringify(o)))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')

/** nepodpísaný JWT („alg: none“) s nárokmi ukážkového účtu */
export function mockToken(role: MockRole): string {
  const claims = { iss: `https://${MOCK_MARKER}`, sub: `mock-${role.id}`, email: role.email, 'cognito:groups': role.groups, exp: 4102444800, ...role.claims }
  return `${b64({ alg: 'none', typ: 'JWT' })}.${b64(claims)}.`
}

const roleKey = (name: string) => `${MOCK_MARKER}-role-${name}`
const outKey = (name: string) => `${MOCK_MARKER}-out-${name}`

/** zvolený ukážkový účet (localStorage, prežije obnovenie); bez voľby prvý zo zoznamu */
export function mockRole(roles: MockRole[], name = 'operator'): MockRole {
  let id: string | null = null
  try { id = localStorage.getItem(roleKey(name)) } catch { /* bez úložiska */ }
  return roles.find((r) => r.id === id) ?? roles[0]
}

/** prepne ukážkový účet a obnoví stránku (aplikácia začne odznova s novou rolou) */
export function setMockRole(id: string, name = 'operator'): void {
  try {
    localStorage.setItem(roleKey(name), id)
    sessionStorage.removeItem(outKey(name))
  } catch { /* bez úložiska */ }
  location.reload()
}

/** náhrada makeOidc: prihlásenie bez prihlasovacej stránky; odhlásenie len skryje reláciu v tejto karte */
export function makeMockOidc(roles: MockRole[], name = 'operator'): Oidc {
  if (!roles.length) throw new Error('makeMockOidc: chýbajú ukážkové účty')
  const signedOut = () => {
    try { return sessionStorage.getItem(outKey(name)) === '1' } catch { return false }
  }
  const session = (): Session | null => {
    if (signedOut()) return null
    const r = mockRole(roles, name)
    const t = mockToken(r)
    return { idToken: t, accessToken: t, refreshToken: '', expiresAt: 4102444800_000, email: r.email, groups: r.groups }
  }
  return {
    async login(returnTo = '') {
      try { sessionStorage.removeItem(outKey(name)) } catch { /* bez úložiska */ }
      location.assign(`${location.pathname}${returnTo ? `#${returnTo}` : ''}`)
      location.reload()
    },
    hasPendingLogin: () => false,
    handleCallback: async () => null,
    current: session,
    idToken: async () => session()?.idToken ?? null,
    logout() {
      try { sessionStorage.setItem(outKey(name), '1') } catch { /* bez úložiska */ }
      location.reload()
    },
  }
}

export interface MockRequest {
  method: string
  /** cesta bez pôvodu, napr. /crm/customers */
  path: string
  query: URLSearchParams
  body: unknown
  /** nároky z tokenu v hlavičke Authorization (null = bez tokenu) */
  claims: Record<string, unknown> | null
  /** hlavičky požiadavky (napr. vlastný token zariadenia) */
  headers?: Headers
}
export interface MockResponse { status: number; body: unknown }
export type MockHandler = (req: MockRequest) => MockResponse | null | Promise<MockResponse | null>

/**
 * Nahradí window.fetch: požiadavky na pôvod zo `routes` (napr. https://crm.mock) vybaví funkcia v prehliadači,
 * ostatné idú normálne do siete. `delayMs` = umelé čakanie, aby boli vidieť spinnery.
 */
export function installMockFetch(routes: Record<string, MockHandler>, opts: { delayMs?: number } = {}): void {
  const real = globalThis.fetch.bind(globalThis)
  const delay = opts.delayMs ?? 250
  globalThis.fetch = async (input, init) => {
    const req = input instanceof Request ? input : null
    const url = new URL(req ? req.url : String(input), location.href)
    const handler = routes[url.origin]
    if (!handler) return real(input, init)
    const headers = new Headers(init?.headers ?? req?.headers)
    const auth = headers.get('authorization')?.replace(/^Bearer\s+/i, '')
    let claims: Record<string, unknown> | null = null
    try { claims = auth ? decodeJwt(auth) : null } catch { claims = null }
    const raw = typeof init?.body === 'string' ? init.body : req ? await req.text() : ''
    let body: unknown = null
    try { body = raw ? JSON.parse(raw) : null } catch { body = raw }
    await new Promise((r) => setTimeout(r, delay))
    let res: MockResponse | null
    try {
      res = await handler({ method: (init?.method ?? req?.method ?? 'GET').toUpperCase(), path: url.pathname, query: url.searchParams, body, claims, headers })
    } catch (e) {
      console.error(`[${MOCK_MARKER}]`, e)
      res = { status: 500, body: { error: 'Chyba ukážkového servera' } }
    }
    res ??= { status: 404, body: { error: 'Neznáma cesta (ukážkové dáta)' } }
    return new Response(JSON.stringify(res.body), { status: res.status, headers: { 'content-type': 'application/json' } })
  }
}

/** skupiny z nárokov ukážkového tokenu */
export const claimGroups = (c: Record<string, unknown> | null): string[] =>
  Array.isArray(c?.['cognito:groups']) ? (c['cognito:groups'] as unknown[]).filter((x): x is string => typeof x === 'string') : []

/** udalosť API Gateway HTTP API (payload 2.0) tak, ako ju dostane Lambda za JWT autorizátorom */
export interface MockHttpEvent {
  rawPath: string
  queryStringParameters: Record<string, string>
  body?: string
  isBase64Encoded: false
  requestContext: { http: { method: string; path: string }; authorizer: { jwt: { claims: Record<string, string> } } }
}

/**
 * Lambda za HTTP API ako ukážkový server: požiadavku prevedie na udalosť (nároky ako z JWT autorizátora –
 * skupiny ako text „[a b]“, presne ako ich posiela API Gateway) a odpoveď späť. Bez tokenu 401 ako autorizátor.
 */
export function lambdaRoute(handler: (e: MockHttpEvent) => Promise<{ statusCode: number; body?: string }>): MockHandler {
  return async (r) => {
    if (!r.claims) return { status: 401, body: { message: 'Unauthorized' } }
    const claims: Record<string, string> = {}
    for (const [k, v] of Object.entries(r.claims)) claims[k] = Array.isArray(v) ? `[${v.join(' ')}]` : String(v)
    const res = await handler({
      rawPath: r.path,
      queryStringParameters: Object.fromEntries(r.query),
      ...(r.body === null ? {} : { body: typeof r.body === 'string' ? r.body : JSON.stringify(r.body) }),
      isBase64Encoded: false,
      requestContext: { http: { method: r.method, path: r.path }, authorizer: { jwt: { claims } } },
    })
    let body: unknown = null
    try { body = res.body ? JSON.parse(res.body) : null } catch { body = res.body }
    return { status: res.statusCode, body }
  }
}

/** ukážkoví operátori admin aplikácie produktu: superadmin, všetko, len čítanie, bez prístupu */
export function adminMockRoles(product: string): MockRole[] {
  return [
    { id: 'superadmin', label: 'Superadmin', email: 'superadmin@aquarium.example', groups: ['superadmin'] },
    { id: product, label: `${product} (všetko)`, email: `${product}@aquarium.example`, groups: [product] },
    { id: `${product}-support`, label: `${product}-support (čítanie)`, email: 'podpora@aquarium.example', groups: [`${product}-support`] },
    { id: 'none', label: 'Bez prístupu', email: 'novy@aquarium.example', groups: [] },
  ]
}

/**
 * DynamoDB Document Client v pamäti (len ukážkové dáta): `send(new GetCommand/PutCommand/QueryCommand/ScanCommand/
 * DeleteCommand)` z @aws-sdk/lib-dynamodb rozpozná podľa názvu triedy. Podmienky a kľúčové výrazy len v jednoduchom tvare,
 * aký používa náš kód: `a = :v`, `attribute_exists(a)`, `attribute_not_exists(a)` spojené cez AND (aj s #mená).
 * `keys(table)` = kľúčové atribúty tabuľky (predvolene pk + sk).
 */
export function memoryDocumentClient(keys: (table: string) => string[] = () => ['pk', 'sk']) {
  const tables = new Map<string, Map<string, Record<string, unknown>>>()
  const table = (name: string) => tables.get(name) ?? tables.set(name, new Map()).get(name)!
  const id = (name: string, item: Record<string, unknown>) => keys(name).map((k) => String(item[k])).join('\u0000')
  const clone = <T>(x: T): T => structuredClone(x)
  type Input = {
    TableName: string; Key?: Record<string, unknown>; Item?: Record<string, unknown>; IndexName?: string
    KeyConditionExpression?: string; ConditionExpression?: string
    ExpressionAttributeNames?: Record<string, string>; ExpressionAttributeValues?: Record<string, unknown>
  }
  function test(expr: string | undefined, item: Record<string, unknown> | undefined, i: Input): boolean {
    if (!expr) return true
    const name = (n: string) => i.ExpressionAttributeNames?.[n] ?? n
    return expr.split(/\s+AND\s+/i).every((part) => {
      const p = part.trim()
      let m = p.match(/^attribute_(not_)?exists\(\s*([#\w]+)\s*\)$/)
      if (m) return (item !== undefined && item[name(m[2])] !== undefined) !== !!m[1]
      m = p.match(/^([#\w]+)\s*=\s*(:\w+)$/)
      if (m) return item !== undefined && item[name(m[1])] === i.ExpressionAttributeValues?.[m[2]]
      throw new Error(`memoryDocumentClient: nepodporovaný výraz ${p}`)
    })
  }
  const fail = () => Object.assign(new Error('The conditional request failed'), { name: 'ConditionalCheckFailedException' })
  return {
    async send(cmd: { input: Input; constructor: { name: string } }): Promise<Record<string, unknown>> {
      const i = cmd.input
      const t = table(i.TableName)
      switch (cmd.constructor.name) {
        case 'GetCommand': {
          const item = t.get(id(i.TableName, i.Key ?? {}))
          return item ? { Item: clone(item) } : {}
        }
        case 'PutCommand': {
          const item = i.Item ?? {}
          if (!test(i.ConditionExpression, t.get(id(i.TableName, item)), i)) throw fail()
          t.set(id(i.TableName, item), clone(item))
          return {}
        }
        case 'DeleteCommand': {
          const k = id(i.TableName, i.Key ?? {})
          if (!test(i.ConditionExpression, t.get(k), i)) throw fail()
          t.delete(k)
          return {}
        }
        case 'QueryCommand':
          return { Items: [...t.values()].filter((it) => test(i.KeyConditionExpression, it, i)).map(clone) }
        case 'ScanCommand':
          return { Items: [...t.values()].map(clone) }
        default:
          throw new Error(`memoryDocumentClient: nepodporovaný príkaz ${cmd.constructor.name}`)
      }
    },
  }
}
