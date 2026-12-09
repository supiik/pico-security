import { describe, expect, it, vi } from 'vitest'
import {
  CLOCK_SKEW_S,
  MAX_SESSION_S,
  MAX_TOKEN_AGE_S,
  TOKEN_REFRESH_MARGIN_S,
  TOTP_FACTOR,
  identityGroupsOf,
  makeIdentityLogin,
  makeIdentityVerifier,
  mapIdentityError,
  parseIdentitySession,
  validateIdentityClaims,
} from '../src/identity.ts'
import type { IdentityDriver, IdentityPolicy, IdentityUser, SignInOutcome, VerifiedIdTokenClaims } from '../src/identity.ts'

const NOW_MS = 1_700_000_000_000
const NOW_S = NOW_MS / 1000
const TENANT = 'Operators-sca79'

const jwt = (claims: object) => `h.${Buffer.from(JSON.stringify(claims)).toString('base64url')}.s`

function goodClaims(overrides: Partial<VerifiedIdTokenClaims> = {}): VerifiedIdTokenClaims {
  return {
    uid: 'op-1',
    sub: 'op-1',
    email: 'op@example.test',
    groups: ['aquarium'],
    auth_time: NOW_S - 60,
    iat: NOW_S - 30,
    exp: NOW_S + 3600,
    firebase: { sign_in_second_factor: TOTP_FACTOR, tenant: TENANT },
    ...overrides,
  }
}

const basePolicy: IdentityPolicy = {
  tenantId: TENANT,
  allowedGroups: ['aquarium'],
}

describe('identityGroupsOf', () => {
  it('extracts non-empty string groups from custom claims', () => {
    expect(identityGroupsOf({ groups: ['aquarium', '', 123, 'superadmin'] })).toEqual(['aquarium', 'superadmin'])
    expect(identityGroupsOf({})).toEqual([])
    expect(identityGroupsOf(undefined)).toEqual([])
  })
})

describe('mapIdentityError', () => {
  it('maps all credential failures to coarse invalidCredentials (no account enumeration)', () => {
    for (const code of [
      'auth/invalid-credential',
      'auth/user-not-found',
      'auth/wrong-password',
      'auth/invalid-email',
      'auth/user-disabled',
      'auth/password-does-not-meet-requirements',
    ]) {
      expect(mapIdentityError({ code, message: 'raw server detail' }, 'credentials')).toBe('invalidCredentials')
    }
  })

  it('maps TOTP, rate-limit, network and unexpected errors safely', () => {
    expect(mapIdentityError({ code: 'auth/invalid-verification-code' }, 'totp')).toBe('invalidCode')
    expect(mapIdentityError({ code: 'auth/code-expired' }, 'totp')).toBe('invalidCode')
    expect(mapIdentityError({ code: 'auth/too-many-requests' }, 'credentials')).toBe('tooManyAttempts')
    expect(mapIdentityError({ code: 'auth/too-many-requests' }, 'totp')).toBe('tooManyAttempts')
    expect(mapIdentityError({ code: 'auth/too-many-requests' }, 'reset')).toBe('tooManyAttempts')
    expect(mapIdentityError({ code: 'auth/network-request-failed' }, 'reset')).toBe('network')
    expect(mapIdentityError(new Error('sensitive internal detail'), 'credentials')).toBe('unknown')
    expect(mapIdentityError({ code: 'auth/invalid-credential' }, 'totp')).toBe('unknown')
  })
})

describe('validateIdentityClaims and parseIdentitySession', () => {
  it('accepts a valid token meeting TOTP, tenant, group, iat and auth_time policy', () => {
    const res = parseIdentitySession(jwt(goodClaims()), basePolicy, NOW_MS)
    expect(res.ok).toBe(true)
    if (res.ok) {
      expect(res.session).toMatchObject({
        sub: 'op-1',
        email: 'op@example.test',
        groups: ['aquarium'],
        authTime: (NOW_S - 60) * 1000,
        issuedAt: (NOW_S - 30) * 1000,
        expiresAt: (NOW_S + 3600) * 1000,
      })
    }
  })

  it('allows superadmin into any app regardless of allowedGroups', () => {
    const res = validateIdentityClaims(goodClaims({ groups: ['superadmin'] }), { tenantId: TENANT, allowedGroups: ['sharpn'] }, NOW_MS)
    expect(res.ok).toBe(true)
  })

  it.each([
    ['missing subject', { uid: undefined, sub: '' }, 'missing_subject'],
    ['missing MFA', { firebase: { tenant: TENANT } }, 'no_mfa'],
    ['non-TOTP MFA (SMS/phone)', { firebase: { tenant: TENANT, sign_in_second_factor: 'phone' } }, 'no_mfa'],
    ['wrong tenant', { firebase: { tenant: 'Customers-123', sign_in_second_factor: TOTP_FACTOR } }, 'wrong_tenant'],
    ['project-level user without tenant', { firebase: { sign_in_second_factor: TOTP_FACTOR } }, 'wrong_tenant'],
    ['no groups', { groups: [] }, 'no_groups'],
    ['group not allowed for this app', { groups: ['orgasm'] }, 'group_not_allowed'],
    ['missing auth_time', { auth_time: undefined }, 'missing_auth_time'],
    ['future auth_time beyond skew', { auth_time: NOW_S + CLOCK_SKEW_S + 1 }, 'future_auth_time'],
    ['session older than 8 h', { auth_time: NOW_S - MAX_SESSION_S - 1 }, 'session_expired'],
    ['missing iat', { iat: undefined }, 'missing_iat'],
    ['future iat beyond skew', { iat: NOW_S + CLOCK_SKEW_S + 1 }, 'future_iat'],
    ['ID token older than 15 min (iat)', { iat: NOW_S - MAX_TOKEN_AGE_S - 1 }, 'token_too_old'],
  ])('rejects: %s', (_label, overrides, expectedReason) => {
    const res = validateIdentityClaims(goodClaims(overrides), basePolicy, NOW_MS)
    expect(res).toEqual({ ok: false, reason: expectedReason })
  })

  it('rejects malformed or expired JWTs on client parseIdentitySession', () => {
    expect(parseIdentitySession('not-a-jwt', basePolicy, NOW_MS)).toEqual({ ok: false, reason: 'invalid_token' })
    expect(parseIdentitySession(jwt(goodClaims({ exp: NOW_S - 1 })), basePolicy, NOW_MS)).toEqual({ ok: false, reason: 'token_expired' })
  })

  it('rejects misconfigured policy (empty tenantId or non-positive limits)', () => {
    expect(() => validateIdentityClaims(goodClaims(), { tenantId: '  ', allowedGroups: ['aquarium'] }, NOW_MS)).toThrow(/tenantId/)
    expect(() => validateIdentityClaims(goodClaims(), { ...basePolicy, maxTokenAgeS: 0 }, NOW_MS)).toThrow(/maxTokenAgeS/)
    expect(() => validateIdentityClaims(goodClaims(), { ...basePolicy, maxSessionS: -1 }, NOW_MS)).toThrow(/maxSessionS/)
  })
})

describe('makeIdentityVerifier (backend)', () => {
  it('enforces checkRevoked = true and returns Operator on valid token', async () => {
    const verifyIdToken = vi.fn(async (_t: string, checkRevoked?: boolean) => {
      expect(checkRevoked).toBe(true)
      return goodClaims()
    })
    const verify = makeIdentityVerifier({ verifyIdToken }, { ...basePolicy, now: () => NOW_MS })
    expect(await verify('valid-token')).toEqual({ sub: 'op-1', email: 'op@example.test', groups: ['aquarium'] })
    expect(verifyIdToken).toHaveBeenCalledWith('valid-token', true)
  })

  it('rejects empty, revoked or policy-violating tokens and logs only opaque uid + reason', async () => {
    const rejected: { uid?: string; reason: string }[] = []
    let result: VerifiedIdTokenClaims | Error = goodClaims()
    const verify = makeIdentityVerifier(
      {
        verifyIdToken: async (_t, checkRevoked) => {
          if (!checkRevoked) throw new Error('checkRevoked required')
          if (result instanceof Error) throw result
          return result
        },
      },
      { ...basePolicy, now: () => NOW_MS, onReject: (info) => rejected.push(info) },
    )

    expect(await verify('')).toBeNull()
    expect(rejected.at(-1)).toEqual({ reason: 'missing_token' })

    result = Object.assign(new Error('Token revoked'), { code: 'auth/id-token-revoked' })
    expect(await verify('revoked')).toBeNull()
    expect(rejected.at(-1)).toEqual({ reason: 'auth/id-token-revoked' })

    result = goodClaims({ iat: NOW_S - MAX_TOKEN_AGE_S - 1 })
    expect(await verify('stale-iat')).toBeNull()
    expect(rejected.at(-1)).toEqual({ uid: 'op-1', reason: 'token_too_old' })
    expect(JSON.stringify(rejected)).not.toContain('op@example.test')

    result = goodClaims({ groups: ['sharpn'] })
    expect(await verify('wrong-app')).toBeNull()
    expect(rejected.at(-1)).toEqual({ uid: 'op-1', reason: 'group_not_allowed' })
  })
})

describe('makeIdentityLogin (frontend controller)', () => {
  function setup(opts: {
    nowMs?: number
    allowedGroups?: readonly string[]
    signIn?: (email: string, password: string) => Promise<SignInOutcome>
    reset?: (email: string) => Promise<void>
    initialUser?: IdentityUser | null
    onLogout?: () => Promise<void> | void
  } = {}) {
    let t = opts.nowMs ?? NOW_MS
    let user: IdentityUser | null = opts.initialUser ?? null
    const signOut = vi.fn(async () => { user = null })
    const sendPasswordReset = vi.fn(opts.reset ?? (async () => {}))
    const signIn = vi.fn(opts.signIn ?? (async () => ({ kind: 'signedIn', user: makeUser() } as SignInOutcome)))

    function makeUser(tokenFn?: (forceRefresh?: boolean) => Promise<string>): IdentityUser {
      const u: IdentityUser = {
        getIdToken: vi.fn(tokenFn ?? (async () => jwt(goodClaims({ iat: t / 1000, auth_time: t / 1000, exp: t / 1000 + 3600 })))),
      }
      user = u
      return u
    }

    const driver: IdentityDriver = {
      signIn,
      sendPasswordReset,
      ready: vi.fn(async () => user),
      currentUser: () => user,
      signOut,
    }
    const login = makeIdentityLogin(
      { tenantId: TENANT, allowedGroups: opts.allowedGroups ?? ['aquarium'], onLogout: opts.onLogout },
      driver,
      { now: () => t },
    )
    return {
      login,
      driver,
      signIn,
      signOut,
      sendPasswordReset,
      makeUser,
      setUser: (u: IdentityUser | null) => { user = u },
      advance: (ms: number) => { t += ms },
      nowS: () => t / 1000,
    }
  }

  it('completes password + TOTP sign-in, strips spaces from TOTP and updates state subscribers', async () => {
    const resolve = vi.fn(async (code: string) => {
      expect(code).toBe('123456')
      return s.makeUser()
    })
    const s = setup({ signIn: async () => ({ kind: 'mfaRequired', totp: { resolve } }) })
    const steps: string[] = []
    const unsub = s.login.subscribe((st) => steps.push(`${st.step}:${st.busy}:${st.error ?? ''}:${st.session ? 'in' : 'out'}`))

    expect(await s.login.submitCredentials('  op@example.test  ', 'long-secret-password')).toBeNull()
    expect(s.signIn).toHaveBeenCalledWith('op@example.test', 'long-secret-password')
    expect(s.login.state()).toMatchObject({ step: 'totp', busy: false, error: null, session: null })

    const session = await s.login.submitTotp('12 34 56')
    expect(session?.email).toBe('op@example.test')
    expect(s.login.state()).toMatchObject({ step: 'credentials', busy: false, error: null })
    expect(s.login.current()?.sub).toBe('op-1')
    expect(steps.length).toBeGreaterThan(0)
    unsub()
  })

  it('immediately rejects and signs out if sign-in succeeds without TOTP MFA or without app group', async () => {
    const s = setup({
      signIn: async () => ({
        kind: 'signedIn',
        user: s.makeUser(async () => jwt(goodClaims({ firebase: { tenant: TENANT } }))),
      }),
    })
    expect(await s.login.submitCredentials('op@example.test', 'secret')).toBeNull()
    expect(s.signOut).toHaveBeenCalledTimes(1)
    expect(s.login.current()).toBeNull()
    expect(s.login.state()).toMatchObject({ step: 'credentials', error: 'invalidCredentials', session: null })

    const s2 = setup({
      allowedGroups: ['sharpn'],
      signIn: async () => ({
        kind: 'mfaRequired',
        totp: { resolve: async () => s2.makeUser(async () => jwt(goodClaims({ groups: ['orgasm'] }))) },
      }),
    })
    await s2.login.submitCredentials('op@example.test', 'secret')
    expect(await s2.login.submitTotp('123456')).toBeNull()
    expect(s2.signOut).toHaveBeenCalledTimes(1)
    expect(s2.login.state()).toMatchObject({ step: 'credentials', error: 'invalidCredentials', session: null })
  })

  it('keeps pending TOTP challenge on invalidCode so user can retry, and resets on session-expired or back()', async () => {
    let attempt = 0
    const s = setup({
      signIn: async () => ({
        kind: 'mfaRequired',
        totp: {
          resolve: async () => {
            attempt++
            if (attempt === 1) throw { code: 'auth/invalid-verification-code' }
            return s.makeUser()
          },
        },
      }),
    })
    await s.login.submitCredentials('op@example.test', 'secret')
    expect(await s.login.submitTotp('000000')).toBeNull()
    expect(s.login.state()).toMatchObject({ step: 'totp', error: 'invalidCode' })

    const session = await s.login.submitTotp('654321')
    expect(session?.sub).toBe('op-1')

    // session-expired returns to credentials
    const sExp = setup({
      signIn: async () => ({
        kind: 'mfaRequired',
        totp: { resolve: async () => { throw { code: 'auth/session-expired' } } },
      }),
    })
    await sExp.login.submitCredentials('op@example.test', 'secret')
    expect(await sExp.login.submitTotp('123456')).toBeNull()
    expect(sExp.login.state()).toMatchObject({ step: 'credentials', error: 'unknown' })

    // back() clears pending TOTP challenge
    const sBack = setup({
      signIn: async () => ({ kind: 'mfaRequired', totp: { resolve: async () => sBack.makeUser() } }),
    })
    await sBack.login.submitCredentials('op@example.test', 'secret')
    sBack.login.back()
    expect(sBack.login.state()).toMatchObject({ step: 'credentials', error: null })
    expect(await sBack.login.submitTotp('123456')).toBeNull()
    expect(sBack.login.state().error).toBe('unknown')
  })

  it('password reset transitions to resetSent even for unknown emails (no enumeration)', async () => {
    const s = setup({ reset: async () => { throw { code: 'auth/user-not-found' } } })
    s.login.forgot()
    expect(s.login.state().step).toBe('reset')
    await s.login.submitReset('nobody@example.test')
    expect(s.login.state()).toMatchObject({ step: 'resetSent', busy: false, error: null })

    const sErr = setup({ reset: async () => { throw { code: 'auth/too-many-requests' } } })
    sErr.login.forgot()
    await sErr.login.submitReset('op@example.test')
    expect(sErr.login.state()).toMatchObject({ step: 'reset', busy: false, error: 'tooManyAttempts' })
  })

  it('init() refreshes a stale (>15 min) cached token if session is still within 8 h, and signs out after 8 h', async () => {
    const authTime = NOW_S - 3600 // 1 h ago
    const staleToken = jwt(goodClaims({ auth_time: authTime, iat: NOW_S - 1200, exp: NOW_S + 2400 }))
    const freshToken = jwt(goodClaims({ auth_time: authTime, iat: NOW_S, exp: NOW_S + 3600 }))
    const getIdToken = vi.fn(async (force?: boolean) => (force ? freshToken : staleToken))
    const s = setup({ initialUser: { getIdToken } })

    const restored = await s.login.init()
    expect(restored?.idToken).toBe(freshToken)
    expect(getIdToken).toHaveBeenNthCalledWith(1, false)
    expect(getIdToken).toHaveBeenNthCalledWith(2, true)

    // session older than 8 h must be signed out immediately without accepting
    const expiredToken = jwt(goodClaims({ auth_time: NOW_S - MAX_SESSION_S - 10, iat: NOW_S, exp: NOW_S + 3600 }))
    const sOld = setup({ initialUser: { getIdToken: vi.fn(async () => expiredToken) } })
    expect(await sOld.login.init()).toBeNull()
    expect(sOld.signOut).toHaveBeenCalledTimes(1)
  })

  it('idToken() caches within 14 min, coalesces concurrent refreshes, and logs out after 8 h or revocation', async () => {
    const onLogout = vi.fn()
    const authTime = NOW_S
    let refreshCount = 0
    let failRefresh = false
    const getIdToken = vi.fn(async (force?: boolean) => {
      if (force) {
        refreshCount++
        if (failRefresh) throw { code: 'auth/user-token-expired' }
      }
      const iat = s.nowS()
      return jwt(goodClaims({ auth_time: authTime, iat, exp: iat + 3600, groups: ['aquarium', 'superadmin'] }))
    })
    const s = setup({ initialUser: { getIdToken }, onLogout })
    await s.login.init()

    // within 14 min: returns cached token without refreshing
    s.advance((MAX_TOKEN_AGE_S - TOKEN_REFRESH_MARGIN_S - 10) * 1000)
    const cached = await s.login.idToken()
    expect(cached).toBeTruthy()
    expect(refreshCount).toBe(0)

    // at 14 min: concurrent callers trigger exactly one forced refresh
    s.advance(15 * 1000)
    const [t1, t2] = await Promise.all([s.login.idToken(), s.login.idToken()])
    expect(t1).toBe(t2)
    expect(refreshCount).toBe(1)
    expect(s.login.current()?.groups).toEqual(['aquarium', 'superadmin'])

    // revocation on refresh logs out cleanly
    failRefresh = true
    s.advance(MAX_TOKEN_AGE_S * 1000)
    expect(await s.login.idToken()).toBeNull()
    expect(s.login.current()).toBeNull()
    expect(onLogout).toHaveBeenCalledTimes(1)
    expect(s.signOut).toHaveBeenCalledTimes(1)
  })

  it('current() is a pure read returning null after 8 h, and idToken() triggers logout()', async () => {
    const onLogout = vi.fn()
    const authTime = NOW_S
    const s = setup({
      initialUser: { getIdToken: vi.fn(async () => jwt(goodClaims({ auth_time: authTime, iat: NOW_S, exp: NOW_S + 3600 }))) },
      onLogout,
    })
    await s.login.init()
    const listener = vi.fn()
    s.login.subscribe(listener)

    s.advance((MAX_SESSION_S + 1) * 1000)
    expect(s.login.current()).toBeNull()
    expect(listener).not.toHaveBeenCalled()

    expect(await s.login.idToken()).toBeNull()
    expect(onLogout).toHaveBeenCalledTimes(1)
    expect(s.signOut).toHaveBeenCalledTimes(1)
  })

  it('discards an in-flight sign-in and signs out if logout() is called concurrently', async () => {
    let finishSignIn!: (outcome: SignInOutcome) => void
    const s = setup({
      signIn: () => new Promise<SignInOutcome>((resolve) => { finishSignIn = resolve }),
    })
    const pending = s.login.submitCredentials('op@example.test', 'secret')
    await s.login.logout()
    finishSignIn({ kind: 'signedIn', user: s.makeUser() })
    expect(await pending).toBeNull()
    expect(s.login.current()).toBeNull()
    expect(s.signOut).toHaveBeenCalledTimes(2)
  })
})
