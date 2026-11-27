import { describe, expect, it, vi } from 'vitest'
import { createHash } from 'node:crypto'
import { base64url, decodeJwt, makeOidc } from '../src/oidc.ts'

const jwt = (claims: object) => `h.${Buffer.from(JSON.stringify(claims)).toString('base64url')}.s`

function memoryStore() {
  const m = new Map<string, string>()
  return { getItem: (k: string) => m.get(k) ?? null, setItem: (k: string, v: string): void => void m.set(k, v), removeItem: (k: string): void => void m.delete(k), m }
}

function setup(responses: { ok: boolean; body: object }[] = []) {
  const storage = memoryStore()
  const calls: { url: string; body: URLSearchParams }[] = []
  const fetchFn = vi.fn(async (url: string | URL | Request, init?: RequestInit) => {
    calls.push({ url: String(url), body: new URLSearchParams(String(init?.body)) })
    const r = responses.shift() ?? { ok: false, body: {} }
    return { ok: r.ok, json: async () => r.body } as Response
  }) as unknown as typeof fetch
  let t = 1_000_000
  const navigated: string[] = []
  let n = 0
  const oidc = makeOidc(
    { domain: 'https://ops.auth.eu-central-1.amazoncognito.com/', clientId: 'cid', redirectUri: 'https://app.example/' },
    {
      fetchFn,
      storage,
      random: (len) => new Uint8Array(len).fill(++n),
      sha256: async (d) => {
        const h = createHash('sha256').update(d).digest()
        return h.buffer.slice(h.byteOffset, h.byteOffset + h.byteLength) as ArrayBuffer
      },
      now: () => t,
      navigate: (u) => void navigated.push(u),
    },
  )
  return { oidc, storage, calls, navigated, advance: (ms: number) => (t += ms) }
}

const tokens = (claims: object = { email: 'op@firma.sk', 'cognito:groups': ['sharpn'] }) => ({
  id_token: jwt(claims), access_token: 'at', refresh_token: 'rt', expires_in: 900,
})

describe('decodeJwt', () => {
  it('prečíta UTF-8 obsah tokenu', () => {
    expect(decodeJwt(jwt({ name: 'Ľubica Šťastná' })).name).toBe('Ľubica Šťastná')
  })
})

describe('login', () => {
  it('presmeruje na prihlasovaciu stránku s PKCE (S256) a state', async () => {
    const { oidc, navigated, storage } = setup()
    await oidc.login('licencie')
    const u = new URL(navigated[0])
    expect(u.origin + u.pathname).toBe('https://ops.auth.eu-central-1.amazoncognito.com/oauth2/authorize')
    expect(u.searchParams.get('response_type')).toBe('code')
    expect(u.searchParams.get('client_id')).toBe('cid')
    expect(u.searchParams.get('redirect_uri')).toBe('https://app.example/')
    expect(u.searchParams.get('scope')).toBe('openid email profile')
    expect(u.searchParams.get('code_challenge_method')).toBe('S256')
    const pending = JSON.parse(storage.m.get('operator-login') as string)
    // challenge = base64url(sha256(verifier)) podľa RFC 7636
    expect(u.searchParams.get('code_challenge')).toBe(base64url(createHash('sha256').update(pending.verifier).digest()))
    expect(u.searchParams.get('state')).toBe(pending.state)
    expect(pending.returnTo).toBe('licencie')
  })
})

describe('handleCallback', () => {
  it('bez kódu nerobí nič', async () => {
    const { oidc } = setup()
    expect(await oidc.handleCallback('https://app.example/#/x')).toBeNull()
  })

  it('vymení kód za tokeny a uloží reláciu', async () => {
    const { oidc, navigated, calls } = setup([{ ok: true, body: tokens() }])
    await oidc.login('x')
    const state = new URL(navigated[0]).searchParams.get('state')
    const r = await oidc.handleCallback(`https://app.example/?code=abc&state=${state}`)
    expect(r?.returnTo).toBe('x')
    expect(r?.session).toMatchObject({ email: 'op@firma.sk', groups: ['sharpn'], refreshToken: 'rt', expiresAt: 1_000_000 + 900_000 })
    expect(calls[0].url).toBe('https://ops.auth.eu-central-1.amazoncognito.com/oauth2/token')
    expect(Object.fromEntries(calls[0].body)).toMatchObject({ grant_type: 'authorization_code', code: 'abc', client_id: 'cid', redirect_uri: 'https://app.example/' })
    expect(calls[0].body.get('code_verifier')).toBeTruthy()
    expect(oidc.current()?.email).toBe('op@firma.sk')
  })

  it('odmietne cudzí state', async () => {
    const { oidc } = setup([{ ok: true, body: tokens() }])
    await oidc.login()
    await expect(oidc.handleCallback('https://app.example/?code=abc&state=podvrh')).rejects.toThrow(/nedá overiť/)
    expect(oidc.current()).toBeNull()
  })

  it('chybu z prihlasovacej stránky (napr. zamietnutý token) ukáže', async () => {
    const { oidc } = setup()
    await expect(oidc.handleCallback('https://app.example/?error=access_denied&error_description=Do+tejto+aplik%C3%A1cie+nem%C3%A1%C5%A1+pr%C3%ADstup.'))
      .rejects.toThrow('Prihlásenie zlyhalo: Do tejto aplikácie nemáš prístup.')
  })
})

describe('idToken', () => {
  async function loggedIn(responses: { ok: boolean; body: object }[]) {
    const s = setup([{ ok: true, body: tokens() }, ...responses])
    await s.oidc.login()
    const state = new URL(s.navigated[0]).searchParams.get('state')
    await s.oidc.handleCallback(`https://app.example/?code=abc&state=${state}`)
    return s
  }

  it('vráti platný token bez volania servera', async () => {
    const s = await loggedIn([])
    expect(await s.oidc.idToken()).toBe(tokens().id_token)
    expect(s.calls).toHaveLength(1)
  })

  it('minútu pred vypršaním token obnoví a refresh token ponechá', async () => {
    const fresh = { ...tokens({ email: 'op@firma.sk', 'cognito:groups': ['sharpn', 'superadmin'] }), refresh_token: undefined as string | undefined }
    const s = await loggedIn([{ ok: true, body: fresh }])
    s.advance(850_000)
    expect(await s.oidc.idToken()).toBe(fresh.id_token)
    expect(Object.fromEntries(s.calls[1].body)).toMatchObject({ grant_type: 'refresh_token', refresh_token: 'rt' })
    expect(s.oidc.current()).toMatchObject({ refreshToken: 'rt', groups: ['sharpn', 'superadmin'] })
  })

  it('keď obnovenie zlyhá (odobratá skupina, vypršané), reláciu zmaže', async () => {
    const s = await loggedIn([{ ok: false, body: { error: 'invalid_grant' } }])
    s.advance(900_000)
    expect(await s.oidc.idToken()).toBeNull()
    expect(s.oidc.current()).toBeNull()
  })
})

describe('logout', () => {
  it('zmaže reláciu a presmeruje na odhlásenie Cognita (zruší aj SSO)', async () => {
    const { oidc, navigated, storage } = setup()
    storage.setItem('operator-session', '{}')
    oidc.logout()
    expect(storage.m.has('operator-session')).toBe(false)
    expect(navigated[0]).toBe('https://ops.auth.eu-central-1.amazoncognito.com/logout?client_id=cid&logout_uri=https%3A%2F%2Fapp.example%2F')
  })
})

describe('dve prihlásenia naraz (meno relácie)', () => {
  it('relácie sa nemiešajú a návrat spracuje len to prihlásenie, ktoré naň čaká', async () => {
    const storage = memoryStore()
    const deps = { storage, navigate: () => {}, random: (len: number) => new Uint8Array(len).fill(7) }
    const customer = makeOidc({ domain: 'https://c.example', clientId: 'c', redirectUri: 'https://app.example/' }, deps)
    const support = makeOidc({ domain: 'https://o.example', clientId: 'o', redirectUri: 'https://app.example/', name: 'support' }, deps)
    await support.login('podpora/C-0001')
    expect(support.hasPendingLogin()).toBe(true)
    expect(customer.hasPendingLogin()).toBe(false)
    expect([...storage.m.keys()]).toEqual(['support-login'])
    expect(() => makeOidc({ domain: 'https://x', clientId: 'x', redirectUri: 'https://x/', name: 'Zlé meno!' })).toThrow()
  })
})
