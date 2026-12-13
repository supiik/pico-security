import { beforeEach, describe, expect, it, vi } from 'vitest'

const state = vi.hoisted(() => {
  const apps: { name: string; options: Record<string, unknown> }[] = []
  const authInstance = {
    tenantId: null as string | null,
    currentUser: null as unknown,
    authStateReady: vi.fn(async () => {}),
  }
  return {
    apps,
    authInstance,
    initializeApp: vi.fn((options: Record<string, unknown>, name: string) => {
      const app = { name, options }
      apps.push(app)
      return app
    }),
    initializeAuth: vi.fn(() => authInstance),
    getAuth: vi.fn(() => authInstance),
    setPersistence: vi.fn(async () => {}),
    signInWithEmailAndPassword: vi.fn(),
    getMultiFactorResolver: vi.fn(),
    sendPasswordResetEmail: vi.fn(async () => {}),
    signOut: vi.fn(async () => {}),
    assertionForSignIn: vi.fn((uid: string, code: string) => ({ uid, code })),
  }
})

vi.mock('firebase/app', () => ({
  getApps: () => state.apps,
  initializeApp: state.initializeApp,
}))

vi.mock('firebase/auth', () => ({
  browserPopupRedirectResolver: { type: 'POPUP_REDIRECT' },
  browserSessionPersistence: { type: 'SESSION' },
  initializeAuth: state.initializeAuth,
  getAuth: state.getAuth,
  setPersistence: state.setPersistence,
  signInWithEmailAndPassword: state.signInWithEmailAndPassword,
  getMultiFactorResolver: state.getMultiFactorResolver,
  sendPasswordResetEmail: state.sendPasswordResetEmail,
  signOut: state.signOut,
  TotpMultiFactorGenerator: {
    FACTOR_ID: 'totp',
    assertionForSignIn: state.assertionForSignIn,
  },
}))

import { makeFirebaseDriver } from '../src/identity-firebase.ts'

describe('makeFirebaseDriver', () => {
  beforeEach(() => {
    state.apps.length = 0
    state.authInstance.tenantId = null
    state.authInstance.currentUser = null
    vi.clearAllMocks()
  })

  it('validates required fields and appName format', () => {
    expect(() => makeFirebaseDriver({ apiKey: '', authDomain: 'a', tenantId: 't' })).toThrow(/required/)
    expect(() => makeFirebaseDriver({ apiKey: 'k', authDomain: 'a', tenantId: '' })).toThrow(/required/)
    expect(() => makeFirebaseDriver({ apiKey: 'k', authDomain: 'a', tenantId: 't', appName: 'Bad Name!' })).toThrow(/appName/)
  })

  it('initializes with browserSessionPersistence, binds tenantId and resolves TOTP MFA', async () => {
    const fakeUser = { getIdToken: vi.fn(async () => 'tok') }
    const resolveSignIn = vi.fn(async () => ({ user: fakeUser }))
    state.signInWithEmailAndPassword.mockRejectedValueOnce({ code: 'auth/multi-factor-auth-required' })
    state.getMultiFactorResolver.mockReturnValueOnce({
      hints: [{ factorId: 'totp', uid: 'enrollment-1' }],
      resolveSignIn,
    })

    const driver = makeFirebaseDriver({ apiKey: 'key-1', authDomain: 'app.example', tenantId: 'Operators-sca79', appName: 'operator' })
    expect(state.initializeAuth).toHaveBeenCalledWith(expect.objectContaining({ name: 'operator' }), {
      persistence: { type: 'SESSION' },
      popupRedirectResolver: { type: 'POPUP_REDIRECT' },
    })
    expect(state.authInstance.tenantId).toBe('Operators-sca79')

    const outcome = await driver.signIn('op@example.test', 'secret')
    expect(outcome.kind).toBe('mfaRequired')
    if (outcome.kind === 'mfaRequired') {
      const user = await outcome.totp.resolve('123456')
      expect(user).toBe(fakeUser)
      expect(state.assertionForSignIn).toHaveBeenCalledWith('enrollment-1', '123456')
      expect(resolveSignIn).toHaveBeenCalledWith({ uid: 'enrollment-1', code: '123456' })
    }
  })

  it('refuses MFA resolvers without a TOTP hint (no SMS fallback)', async () => {
    state.signInWithEmailAndPassword.mockRejectedValueOnce({ code: 'auth/multi-factor-auth-required' })
    state.getMultiFactorResolver.mockReturnValueOnce({
      hints: [{ factorId: 'phone', uid: 'sms-1' }],
      resolveSignIn: vi.fn(),
    })
    const driver = makeFirebaseDriver({ apiKey: 'key-1', authDomain: 'app.example', tenantId: 'Operators-sca79' })
    await expect(driver.signIn('op@example.test', 'secret')).rejects.toMatchObject({ code: 'auth/unsupported-second-factor' })
  })

  it('reuses an existing app with matching config and rejects mismatched options on the same appName', async () => {
    makeFirebaseDriver({ apiKey: 'key-1', authDomain: 'app.example', tenantId: 'Operators-sca79', appName: 'operator' })
    const second = makeFirebaseDriver({ apiKey: 'key-1', authDomain: 'app.example', tenantId: 'Operators-sca79', appName: 'operator' })
    await second.ready()
    expect(state.initializeApp).toHaveBeenCalledTimes(1)
    expect(state.setPersistence).toHaveBeenCalledWith(state.authInstance, { type: 'SESSION' })

    expect(() =>
      makeFirebaseDriver({ apiKey: 'different-key', authDomain: 'app.example', tenantId: 'Operators-sca79', appName: 'operator' }),
    ).toThrow(/different options/)

    expect(() =>
      makeFirebaseDriver({
        apiKey: 'key-1',
        authDomain: 'app.example',
        projectId: 'other-project',
        tenantId: 'Operators-sca79',
        appName: 'operator',
      }),
    ).toThrow(/different options/)

    expect(() =>
      makeFirebaseDriver({ apiKey: 'key-1', authDomain: 'app.example', tenantId: 'Customers-other', appName: 'operator' }),
    ).toThrow(/different tenantId/)
  })
})
