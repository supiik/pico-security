import { describe, expect, it, vi } from 'vitest'
import {
  CLOCK_SKEW_S,
  GOOGLE_PROVIDER,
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
import type {
  IdentityDriver,
  IdentityPolicy,
  IdentitySession,
  IdentityUser,
  SignInOutcome,
  VerifiedIdTokenClaims,
} from '../src/identity.ts'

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
      'auth/weak-password',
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
    ['whitespace-only subject', { uid: '   ', sub: ' \t ' }, 'missing_subject'],
    ['mismatched uid and sub', { uid: 'op-1', sub: 'op-2' }, 'invalid_token'],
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
    ['missing exp', { exp: undefined }, 'token_expired'],
    ['expired exp', { exp: NOW_S - 1 }, 'token_expired'],
  ])('rejects: %s', (_label, overrides, expectedReason) => {
    const res = validateIdentityClaims(goodClaims(overrides), basePolicy, NOW_MS)
    expect(res).toEqual({ ok: false, reason: expectedReason })
  })

  it('rejects malformed, unsigned, non-object or expired JWTs on client parseIdentitySession', () => {
    expect(parseIdentitySession('not-a-jwt', basePolicy, NOW_MS)).toEqual({ ok: false, reason: 'invalid_token' })
    expect(parseIdentitySession('only.two', basePolicy, NOW_MS)).toEqual({ ok: false, reason: 'invalid_token' })
    expect(parseIdentitySession(`h.${Buffer.from(JSON.stringify(goodClaims())).toString('base64url')}.`, basePolicy, NOW_MS)).toEqual({
      ok: false,
      reason: 'invalid_token',
    })
    for (const nonObject of ['null', '42', '"str"', '[1,2]']) {
      const tok = `h.${Buffer.from(nonObject).toString('base64url')}.s`
      expect(parseIdentitySession(tok, basePolicy, NOW_MS)).toEqual({ ok: false, reason: 'invalid_token' })
    }
    expect(validateIdentityClaims(null as unknown as Record<string, unknown>, basePolicy, NOW_MS)).toEqual({
      ok: false,
      reason: 'invalid_token',
    })
    expect(parseIdentitySession(jwt(goodClaims({ exp: NOW_S - 1 })), basePolicy, NOW_MS)).toEqual({ ok: false, reason: 'token_expired' })
  })

  it('rejects misconfigured policy (empty tenantId, non-positive limits, or limits exceeding production maximums)', () => {
    expect(() => validateIdentityClaims(goodClaims(), { tenantId: '  ', allowedGroups: ['aquarium'] }, NOW_MS)).toThrow(/tenantId/)
    expect(() => validateIdentityClaims(goodClaims(), { ...basePolicy, maxTokenAgeS: 0 }, NOW_MS)).toThrow(/maxTokenAgeS/)
    expect(() => validateIdentityClaims(goodClaims(), { ...basePolicy, maxSessionS: -1 }, NOW_MS)).toThrow(/maxSessionS/)
    expect(() => validateIdentityClaims(goodClaims(), { ...basePolicy, maxTokenAgeS: MAX_TOKEN_AGE_S + 1 }, NOW_MS)).toThrow(/must not exceed/)
    expect(() => validateIdentityClaims(goodClaims(), { ...basePolicy, maxSessionS: MAX_SESSION_S + 1 }, NOW_MS)).toThrow(/must not exceed/)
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

    result = goodClaims({ exp: NOW_S - 1 })
    expect(await verify('expired-exp')).toBeNull()
    expect(rejected.at(-1)).toEqual({ uid: 'op-1', reason: 'token_expired' })

    result = Object.assign(new Error('Verifier leak'), { code: 'bad code op@example.test' })
    expect(await verify('unsafe-code')).toBeNull()
    expect(rejected.at(-1)).toEqual({ reason: 'invalid_token' })
    expect(JSON.stringify(rejected)).not.toContain('op@example.test')
  })
})

describe('makeIdentityLogin (frontend controller)', () => {
  function setup(opts: {
    nowMs?: number
    allowedGroups?: readonly string[]
    signIn?: (email: string, password: string) => Promise<SignInOutcome>
    reset?: (email: string) => Promise<void>
    initialUser?: IdentityUser | null
    onLogout?: (session: IdentitySession | null) => Promise<void> | void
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

    // unrecoverable MFA session / account errors return to credentials
    for (const expiredCode of [
      'auth/session-expired',
      'auth/invalid-multi-factor-session',
      'auth/missing-multi-factor-session',
      'auth/multi-factor-info-not-found',
      'auth/user-disabled',
    ]) {
      const sExp = setup({
        signIn: async () => ({
          kind: 'mfaRequired',
          totp: { resolve: async () => { throw { code: expiredCode } } },
        }),
      })
      await sExp.login.submitCredentials('op@example.test', 'secret')
      expect(await sExp.login.submitTotp('123456')).toBeNull()
      expect(sExp.login.state()).toMatchObject({ step: 'credentials', error: 'unknown' })
    }

    // back() clears pending TOTP challenge (even if an invalid code format is submitted afterwards)
    const sBack = setup({
      signIn: async () => ({ kind: 'mfaRequired', totp: { resolve: async () => sBack.makeUser() } }),
    })
    await sBack.login.submitCredentials('op@example.test', 'secret')
    sBack.login.back()
    expect(sBack.login.state()).toMatchObject({ step: 'credentials', error: null })
    expect(await sBack.login.submitTotp('12')).toBeNull()
    expect(sBack.login.state()).toMatchObject({ step: 'credentials', error: 'unknown' })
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

  it('passes the previous session to onLogout after clearing local state so server revocation can use idToken', async () => {
    let seenInHook: { argToken: string | undefined; currentDuringHook: IdentitySession | null } | null = null
    const s = setup({
      initialUser: { getIdToken: vi.fn(async () => jwt(goodClaims({ auth_time: NOW_S, iat: NOW_S, exp: NOW_S + 3600 }))) },
      onLogout: (prev) => {
        seenInHook = { argToken: prev?.idToken, currentDuringHook: s.login.current() }
      },
    })
    const active = await s.login.init()
    expect(active?.idToken).toBeTruthy()

    await s.login.logout()
    expect(seenInHook).toEqual({ argToken: active?.idToken, currentDuringHook: null })
  })

  it('preserves session across transient network errors on refresh and signs out if driver loses currentUser', async () => {
    let offline = true
    const authTime = NOW_S
    const getIdToken = vi.fn(async (force?: boolean) => {
      if (force && offline) throw { code: 'auth/network-request-failed' }
      const iat = s.nowS()
      return jwt(goodClaims({ auth_time: authTime, iat, exp: iat + 3600 }))
    })
    const onLogout = vi.fn()
    const s = setup({ initialUser: { getIdToken }, onLogout })
    await s.login.init()

    // advance to 14 min refresh threshold while offline: idToken() fails closed (null) without destroying session
    s.advance(MAX_TOKEN_AGE_S * 1000)
    expect(await s.login.idToken()).toBeNull()
    expect(s.login.current()?.sub).toBe('op-1')
    expect(onLogout).not.toHaveBeenCalled()
    expect(s.signOut).not.toHaveBeenCalled()

    // connectivity returns: next idToken() refreshes and succeeds
    offline = false
    const refreshed = await s.login.idToken()
    expect(refreshed).toBeTruthy()

    // if driver unexpectedly loses currentUser while state.session is active, idToken() heals via logout()
    s.setUser(null)
    expect(await s.login.idToken()).toBeNull()
    expect(s.login.current()).toBeNull()
    expect(s.login.state().session).toBeNull()
    expect(onLogout).toHaveBeenCalledTimes(1)
  })
})

describe('first-time TOTP MFA enrollment', () => {
  function enrollHarness(opts: {
    noMfaClaims?: Record<string, unknown>
    postEnrollClaims?: Record<string, unknown>
    startTotpEnroll?: (user: IdentityUser) => Promise<{ otpauthUri: string; secretKey: string; finish: (code: string) => Promise<IdentityUser> }>
  } = {}) {
    const signOut = vi.fn(async () => { currentUser = null })
    let enrolled = false
    let refreshedAfterEnroll = false
    let currentUser: IdentityUser | null = null
    const user: IdentityUser = {
      getIdToken: vi.fn(async (force?: boolean) => {
        if (force && enrolled) refreshedAfterEnroll = true
        if (refreshedAfterEnroll) return jwt(opts.postEnrollClaims ?? goodClaims())
        return jwt(opts.noMfaClaims ?? goodClaims({ firebase: { tenant: TENANT, sign_in_provider: 'password' } }))
      }),
    }
    const finish = vi.fn(async (_code: string) => {
      enrolled = true
      return user
    })
    const startTotpEnroll = vi.fn(opts.startTotpEnroll ?? (async () => ({
      otpauthUri: 'otpauth://totp/Pico%20Aquatic:op%40example.test?secret=ABCDEF&issuer=Pico%20Aquatic',
      secretKey: 'ABCDEF',
      finish,
    })))
    const driver: IdentityDriver = {
      signIn: async () => {
        currentUser = user
        return { kind: 'signedIn', user }
      },
      startTotpEnroll,
      sendPasswordReset: async () => {},
      ready: async () => currentUser,
      currentUser: () => currentUser,
      signOut,
    }
    const login = makeIdentityLogin(
      { tenantId: TENANT, allowedGroups: ['aquarium'] },
      driver,
      { now: () => NOW_MS },
    )
    return { login, signOut, startTotpEnroll, finish, user }
  }

  it('enrolls TOTP when only MFA is missing, refreshes token, and enforces requireMfa', async () => {
    const h = enrollHarness()
    expect(await h.login.submitCredentials('op@example.test', 'strong-pass-1234!')).toBeNull()
    expect(h.login.state()).toMatchObject({
      step: 'totpEnroll',
      busy: false,
      error: null,
      session: null,
      totpEnroll: {
        otpauthUri: 'otpauth://totp/Pico%20Aquatic:op%40example.test?secret=ABCDEF&issuer=Pico%20Aquatic',
        secretKey: 'ABCDEF',
      },
    })
    const session = await h.login.submitTotp('123 456')
    expect(h.finish).toHaveBeenCalledWith('123456')
    expect(h.user.getIdToken).toHaveBeenCalledWith(true)
    expect(session?.sub).toBe('op-1')
    expect(h.login.state().totpEnroll).toBeNull()
  })

  it('refuses enrollment and signs out when groups or tenant are invalid', async () => {
    const h = enrollHarness({
      noMfaClaims: goodClaims({ groups: [], firebase: { tenant: TENANT, sign_in_provider: 'password' } }),
    })
    expect(await h.login.submitCredentials('op@example.test', 'strong-pass-1234!')).toBeNull()
    expect(h.startTotpEnroll).not.toHaveBeenCalled()
    expect(h.signOut).toHaveBeenCalledTimes(1)
    expect(h.login.state()).toMatchObject({ step: 'credentials', error: 'invalidCredentials', session: null, totpEnroll: null })
  })

  it('signs out if post-enrollment token still lacks MFA claim', async () => {
    const h = enrollHarness({
      postEnrollClaims: goodClaims({ firebase: { tenant: TENANT, sign_in_provider: 'password' } }),
    })
    await h.login.submitCredentials('op@example.test', 'strong-pass-1234!')
    expect(await h.login.submitTotp('123456')).toBeNull()
    expect(h.signOut).toHaveBeenCalledTimes(1)
    expect(h.login.state()).toMatchObject({ step: 'credentials', error: 'invalidCredentials', session: null, totpEnroll: null })
  })

  it('keeps enrollment state on invalid code and signs out on startTotpEnroll error or requires-recent-login', async () => {
    const hRetry = enrollHarness({
      startTotpEnroll: async () => ({
        otpauthUri: 'otpauth://totp/x',
        secretKey: 'SECRET',
        finish: async () => { throw { code: 'auth/invalid-verification-code' } },
      }),
    })
    await hRetry.login.submitCredentials('op@example.test', 'strong-pass-1234!')
    expect(await hRetry.login.submitTotp('000000')).toBeNull()
    expect(hRetry.login.state()).toMatchObject({ step: 'totpEnroll', error: 'invalidCode' })
    expect(hRetry.signOut).not.toHaveBeenCalled()

    const hStartErr = enrollHarness({
      startTotpEnroll: async () => { throw { code: 'auth/unverified-email' } },
    })
    await hStartErr.login.submitCredentials('op@example.test', 'strong-pass-1234!')
    expect(hStartErr.signOut).toHaveBeenCalledTimes(1)
    expect(hStartErr.login.state()).toMatchObject({ step: 'credentials', totpEnroll: null })

    const hExpired = enrollHarness({
      startTotpEnroll: async () => ({
        otpauthUri: 'otpauth://totp/x',
        secretKey: 'SECRET',
        finish: async () => { throw { code: 'auth/requires-recent-login' } },
      }),
    })
    await hExpired.login.submitCredentials('op@example.test', 'strong-pass-1234!')
    await hExpired.login.submitTotp('123456')
    expect(hExpired.signOut).toHaveBeenCalledTimes(1)
    expect(hExpired.login.state()).toMatchObject({ step: 'credentials', error: 'unknown', totpEnroll: null })

    // back() and forgot() sign out active enrollment
    const hBack = enrollHarness()
    await hBack.login.submitCredentials('op@example.test', 'strong-pass-1234!')
    hBack.login.back()
    expect(hBack.login.state()).toMatchObject({ step: 'credentials', totpEnroll: null })
    expect(hBack.signOut).toHaveBeenCalledTimes(1)

    const hForgot = enrollHarness()
    await hForgot.login.submitCredentials('op@example.test', 'strong-pass-1234!')
    hForgot.login.forgot()
    expect(hForgot.login.state()).toMatchObject({ step: 'reset', totpEnroll: null })
    expect(hForgot.signOut).toHaveBeenCalledTimes(1)
  })
})

describe('Google SSO and trustedMfaProviders', () => {
  it('accepts google.com provider without TOTP when trusted and email is verified', () => {
    const googleClaims = goodClaims({ email_verified: true, firebase: { tenant: TENANT, sign_in_provider: GOOGLE_PROVIDER } })
    const unverifiedGoogle = goodClaims({ email_verified: false, firebase: { tenant: TENANT, sign_in_provider: GOOGLE_PROVIDER } })
    const missingVerifiedGoogle = goodClaims({ firebase: { tenant: TENANT, sign_in_provider: GOOGLE_PROVIDER } })
    const passwordClaims = goodClaims({ email_verified: true, firebase: { tenant: TENANT, sign_in_provider: 'password' } })
    const trustedPolicy: IdentityPolicy = { tenantId: TENANT, allowedGroups: ['*'], trustedMfaProviders: [GOOGLE_PROVIDER] }

    expect(validateIdentityClaims(googleClaims, trustedPolicy, NOW_MS)).toMatchObject({ ok: true })
    expect(validateIdentityClaims(unverifiedGoogle, trustedPolicy, NOW_MS)).toEqual({ ok: false, reason: 'email_not_verified' })
    expect(validateIdentityClaims(missingVerifiedGoogle, trustedPolicy, NOW_MS)).toEqual({ ok: false, reason: 'email_not_verified' })
    expect(validateIdentityClaims(passwordClaims, trustedPolicy, NOW_MS)).toEqual({ ok: false, reason: 'no_mfa' })
    expect(validateIdentityClaims(googleClaims, { tenantId: TENANT, allowedGroups: ['*'] }, NOW_MS)).toEqual({
      ok: false,
      reason: 'no_mfa',
    })
    expect(() => validateIdentityClaims(passwordClaims, {
      tenantId: TENANT,
      allowedGroups: ['*'],
      trustedMfaProviders: ['password'],
    }, NOW_MS)).toThrow(/non-federated provider/)
  })

  it('signs in with Google SSO, signs out on rejected claims, and silently ignores popup cancellation', async () => {
    const googleToken = jwt(goodClaims({ email_verified: true, firebase: { tenant: TENANT, sign_in_provider: GOOGLE_PROVIDER } }))
    const user: IdentityUser = { getIdToken: vi.fn(async () => googleToken) }
    const signOut = vi.fn(async () => {})
    let current: IdentityUser | null = null
    const driver: IdentityDriver = {
      signIn: async () => { current = user; return { kind: 'signedIn', user } },
      signInWithGoogle: async () => { current = user; return { kind: 'signedIn', user } },
      sendPasswordReset: async () => {},
      ready: async () => null,
      currentUser: () => current,
      signOut,
    }
    const login = makeIdentityLogin(
      { tenantId: TENANT, allowedGroups: ['*'], trustedMfaProviders: [GOOGLE_PROVIDER] },
      driver,
      { now: () => NOW_MS },
    )
    const session = await login.submitGoogle()
    expect(session?.sub).toBeTruthy()
    expect(login.state()).toMatchObject({ step: 'credentials', busy: false, error: null })
    expect(signOut).not.toHaveBeenCalled()

    const badToken = jwt(goodClaims({ email_verified: false, firebase: { tenant: TENANT, sign_in_provider: GOOGLE_PROVIDER } }))
    const badUser: IdentityUser = { getIdToken: vi.fn(async () => badToken) }
    const badSignOut = vi.fn(async () => {})
    const badLogin = makeIdentityLogin(
      { tenantId: TENANT, allowedGroups: ['*'], trustedMfaProviders: [GOOGLE_PROVIDER] },
      {
        ...driver,
        currentUser: () => null,
        signInWithGoogle: async () => ({ kind: 'signedIn', user: badUser }),
        signOut: badSignOut,
      },
      { now: () => NOW_MS },
    )
    expect(await badLogin.submitGoogle()).toBeNull()
    expect(badSignOut).toHaveBeenCalledTimes(1)
    expect(badLogin.state()).toMatchObject({ step: 'credentials', busy: false, error: 'invalidCredentials' })

    const cancelDriver: IdentityDriver = {
      ...driver,
      currentUser: () => null,
      signInWithGoogle: async () => { throw { code: 'auth/popup-closed-by-user' } },
    }
    const cancelLogin = makeIdentityLogin(
      { tenantId: TENANT, allowedGroups: ['*'], trustedMfaProviders: [GOOGLE_PROVIDER] },
      cancelDriver,
      { now: () => NOW_MS },
    )
    expect(await cancelLogin.submitGoogle()).toBeNull()
    expect(cancelLogin.state()).toMatchObject({ step: 'credentials', busy: false, error: null })
  })
})
