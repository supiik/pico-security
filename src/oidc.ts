// Prihlásenie operátora cez prihlasovaciu stránku Cognita (managed login): OAuth 2.0 authorization code + PKCE.
// Spoločné pre aquarium a všetky admin aplikácie (jediná verzia v balíku @supiik/pico-security).
//
// - Tokeny sú len v sessionStorage tejto karty; SSO medzi aplikáciami drží cookie prihlasovacej stránky Cognita.
// - Bez tajomstva v prehliadači: klient poolu nemá client secret, kód chráni PKCE (RFC 7636) a `state`.
// - Odhlásenie zruší aj SSO reláciu, teda odhlási zo všetkých admin aplikácií v tomto prehliadači.

export interface OidcConfig {
  /** https://<prefix>.auth.<región>.amazoncognito.com */
  domain: string
  clientId: string
  /** adresa aplikácie, kam sa prihlásenie vráti – musí byť v zozname klienta (aquarium, config/apps.ts) */
  redirectUri: string
  scopes?: string[]
  /**
   * meno relácie v sessionStorage (predvolené „operator“); aplikácia s dvoma prihláseniami naraz
   * (terrarium: zákazník + operátor v režime podpory) ich takto oddelí
   */
  name?: string
}

export interface Session {
  idToken: string
  accessToken: string
  refreshToken: string
  /** ms od 1970, kedy ID token vyprší */
  expiresAt: number
  email: string
  groups: string[]
}

type KeyValueStore = Pick<Storage, 'getItem' | 'setItem' | 'removeItem'>

export interface OidcDeps {
  fetchFn?: typeof fetch
  storage?: KeyValueStore | null
  random?: (bytes: number) => Uint8Array
  sha256?: (data: Uint8Array) => Promise<ArrayBuffer>
  now?: () => number
  navigate?: (url: string) => void
}

export class OidcError extends Error {}

interface TokenResponse {
  id_token: string
  access_token: string
  refresh_token?: string
  expires_in: number
}
interface Pending {
  verifier: string
  state: string
  returnTo: string
}


export function base64url(bytes: Uint8Array): string {
  let s = ''
  for (const b of bytes) s += String.fromCharCode(b)
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

/** obsah JWT bez overenia podpisu – overuje ho API Gateway; tu len na zobrazenie e-mailu a skupín */
export function decodeJwt(token: string): Record<string, unknown> {
  const part = token.split('.')[1]
  if (!part) throw new OidcError('Neplatný token.')
  const b64 = part.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(part.length / 4) * 4, '=')
  const bytes = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0))
  return JSON.parse(new TextDecoder().decode(bytes)) as Record<string, unknown>
}

export function groupsOf(claims: Record<string, unknown>): string[] {
  const g = claims['cognito:groups']
  return Array.isArray(g) ? g.filter((x): x is string => typeof x === 'string') : []
}

export function makeOidc(cfg: OidcConfig, deps: OidcDeps = {}) {
  const name = cfg.name ?? 'operator'
  if (!/^[a-z][a-z0-9-]{0,30}$/.test(name)) throw new OidcError(`Neplatné meno relácie: ${name}`)
  const SESSION_KEY = `${name}-session`
  const PENDING_KEY = `${name}-login`
  const fetchFn = deps.fetchFn ?? ((...a: Parameters<typeof fetch>) => fetch(...a))
  const storage = deps.storage === undefined ? (globalThis.sessionStorage ?? null) : deps.storage
  const random = deps.random ?? ((n: number) => crypto.getRandomValues(new Uint8Array(n)))
  const sha256 = deps.sha256 ?? ((d: Uint8Array) => crypto.subtle.digest('SHA-256', d as BufferSource))
  const now = deps.now ?? (() => Date.now())
  const navigate = deps.navigate ?? ((url: string) => globalThis.location.assign(url))
  const scopes = cfg.scopes ?? ['openid', 'email', 'profile']
  const domain = cfg.domain.replace(/\/+$/, '')

  const read = <T>(key: string): T | null => {
    try {
      return JSON.parse(storage?.getItem(key) || 'null') as T | null
    } catch {
      return null
    }
  }
  const write = (key: string, value: unknown) => {
    try {
      if (value == null) storage?.removeItem(key)
      else storage?.setItem(key, JSON.stringify(value))
    } catch { /* plné alebo zakázané úložisko – prihlásenie platí len do obnovenia stránky */ }
  }

  function toSession(t: TokenResponse, previousRefresh = ''): Session {
    const claims = decodeJwt(t.id_token)
    return {
      idToken: t.id_token,
      accessToken: t.access_token,
      refreshToken: t.refresh_token || previousRefresh,
      expiresAt: now() + t.expires_in * 1000,
      email: typeof claims.email === 'string' ? claims.email : '',
      groups: groupsOf(claims),
    }
  }

  async function token(body: Record<string, string>): Promise<TokenResponse> {
    const r = await fetchFn(`${domain}/oauth2/token`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ client_id: cfg.clientId, ...body }).toString(),
    })
    const data = (await r.json().catch(() => ({}))) as Partial<TokenResponse> & { error?: string }
    if (!r.ok || !data.id_token || !data.access_token || !data.expires_in) {
      throw new OidcError(data.error === 'invalid_grant' ? 'Prihlásenie vypršalo, prihlás sa znova.' : 'Prihlásenie zlyhalo.')
    }
    return data as TokenResponse
  }

  return {
    /** presmeruje na prihlasovaciu stránku; `returnTo` = časť adresy za # na návrat po prihlásení */
    async login(returnTo = ''): Promise<void> {
      const verifier = base64url(random(48))
      const state = base64url(random(16))
      write(PENDING_KEY, { verifier, state, returnTo } satisfies Pending)
      const challenge = base64url(new Uint8Array(await sha256(new TextEncoder().encode(verifier))))
      const q = new URLSearchParams({
        response_type: 'code',
        client_id: cfg.clientId,
        redirect_uri: cfg.redirectUri,
        scope: scopes.join(' '),
        state,
        code_challenge: challenge,
        code_challenge_method: 'S256',
      })
      navigate(`${domain}/oauth2/authorize?${q}`)
    },

    /** čaká toto prihlásenie na návrat z prihlasovacej stránky? (pri dvoch prihláseniach určí, ktoré spracuje návrat) */
    hasPendingLogin(): boolean {
      return read<Pending>(PENDING_KEY) !== null
    },

    /** po návrate z prihlasovacej stránky vymení kód za tokeny; null = v adrese nie je kód ani chyba */
    async handleCallback(url: string): Promise<{ session: Session; returnTo: string } | null> {
      const u = new URL(url)
      const error = u.searchParams.get('error')
      const code = u.searchParams.get('code')
      if (!error && !code) return null
      const pending = read<Pending>(PENDING_KEY)
      write(PENDING_KEY, null)
      if (error) {
        const detail = u.searchParams.get('error_description')
        throw new OidcError(detail ? `Prihlásenie zlyhalo: ${detail}` : 'Prihlásenie zlyhalo.')
      }
      if (!pending || pending.state !== u.searchParams.get('state')) {
        throw new OidcError('Prihlásenie sa nedá overiť (iná karta alebo staré okno). Skús to znova.')
      }
      const session = toSession(await token({
        grant_type: 'authorization_code',
        code: code as string,
        redirect_uri: cfg.redirectUri,
        code_verifier: pending.verifier,
      }))
      write(SESSION_KEY, session)
      return { session, returnTo: pending.returnTo }
    },

    current(): Session | null {
      return read<Session>(SESSION_KEY)
    },

    /** platný ID token, podľa potreby obnovený; null = treba sa prihlásiť (aj keď operátorovi zobrali skupinu) */
    async idToken(): Promise<string | null> {
      const s = read<Session>(SESSION_KEY)
      if (!s) return null
      if (s.expiresAt - 60_000 > now()) return s.idToken
      if (!s.refreshToken) {
        write(SESSION_KEY, null)
        return null
      }
      try {
        const fresh = toSession(await token({ grant_type: 'refresh_token', refresh_token: s.refreshToken }), s.refreshToken)
        write(SESSION_KEY, fresh)
        return fresh.idToken
      } catch {
        write(SESSION_KEY, null)
        return null
      }
    },

    /** odhlásenie z tejto karty aj z SSO relácie (všetky admin aplikácie v prehliadači) */
    logout(): void {
      write(SESSION_KEY, null)
      navigate(`${domain}/logout?${new URLSearchParams({ client_id: cfg.clientId, logout_uri: cfg.redirectUri })}`)
    },
  }
}

export type Oidc = ReturnType<typeof makeOidc>
