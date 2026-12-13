// Browser Firebase Auth adapter for Google Cloud Identity Platform (@supiik/pico-security/identity).
// Separate subpath export so backend/AWS consumers of @supiik/pico-security never import the Firebase Web SDK.
// Persistence is pinned to browserSessionPersistence (tab sessionStorage, matching oidc.ts).
import { getApps, initializeApp } from 'firebase/app'
import type { FirebaseApp } from 'firebase/app'
import {
  browserPopupRedirectResolver,
  browserSessionPersistence,
  getAuth,
  getMultiFactorResolver,
  GoogleAuthProvider,
  initializeAuth,
  multiFactor,
  sendPasswordResetEmail,
  setPersistence,
  signInWithEmailAndPassword,
  signInWithPopup,
  signOut,
  TotpMultiFactorGenerator,
} from 'firebase/auth'
import type { Auth, MultiFactorError, User } from 'firebase/auth'
import { makeIdentityLogin } from './identity.ts'
import type { IdentityDriver, IdentityLoginConfig, IdentityLoginDeps, SignInOutcome, TotpEnrollment } from './identity.ts'

export interface FirebaseIdentityConfig {
  /** public Firebase Web API key (restricted by HTTP referrer in GCP) */
  apiKey: string
  /** authorized authDomain for this environment */
  authDomain: string
  /** optional GCP project ID */
  projectId?: string
  /** Identity Platform tenant ID (required; binds all sign-in and reset calls to this tenant) */
  tenantId: string
  /** named Firebase app instance to isolate concurrent sign-ins (e.g. terrarium customer + support) */
  appName?: string
}

export interface FirebaseLoginConfig extends FirebaseIdentityConfig, Omit<IdentityLoginConfig, 'tenantId'> {}

const APP_NAME_RE = /^[a-z][a-z0-9-]{0,30}$/

function getOrCreateApp(cfg: FirebaseIdentityConfig, appName: string): { app: FirebaseApp; created: boolean } {
  const existing = getApps().find((a) => a.name === appName)
  if (existing) {
    if (
      existing.options.apiKey !== cfg.apiKey
      || existing.options.authDomain !== cfg.authDomain
      || (existing.options.projectId ?? undefined) !== cfg.projectId
    ) {
      throw new Error(`FirebaseIdentityConfig: appName "${appName}" is already initialized with different options`)
    }
    return { app: existing, created: false }
  }
  const app = initializeApp(
    {
      apiKey: cfg.apiKey,
      authDomain: cfg.authDomain,
      ...(cfg.projectId ? { projectId: cfg.projectId } : {}),
    },
    appName,
  )
  return { app, created: true }
}

function initSessionAuth(app: FirebaseApp, created: boolean): { auth: Auth; ensurePersistence: () => Promise<void> } {
  if (created) {
    try {
      const auth = initializeAuth(app, {
        persistence: browserSessionPersistence,
        popupRedirectResolver: browserPopupRedirectResolver,
      })
      return { auth, ensurePersistence: async () => {} }
    } catch { /* fall back to getAuth if Auth was already initialized on this app */ }
  }
  const auth = getAuth(app)
  let persisted = false
  return {
    auth,
    ensurePersistence: async () => {
      if (persisted) return
      await setPersistence(auth, browserSessionPersistence)
      persisted = true
    },
  }
}

/** creates an IdentityDriver backed by the Firebase Web SDK, pinned to sessionStorage and the given tenant */
export function makeFirebaseDriver(cfg: FirebaseIdentityConfig): IdentityDriver {
  const apiKey = cfg.apiKey.trim()
  const authDomain = cfg.authDomain.trim()
  const tenantId = cfg.tenantId.trim()
  const projectId = cfg.projectId?.trim() || undefined
  const appName = cfg.appName ?? 'pico-identity'
  if (!apiKey || !authDomain || !tenantId) {
    throw new Error('FirebaseIdentityConfig: apiKey, authDomain and tenantId are required')
  }
  if (!APP_NAME_RE.test(appName)) {
    throw new Error(`FirebaseIdentityConfig: invalid appName "${appName}"`)
  }

  const { app, created } = getOrCreateApp({ ...cfg, apiKey, authDomain, tenantId, projectId }, appName)
  const { auth, ensurePersistence } = initSessionAuth(app, created)
  if (auth.tenantId && auth.tenantId !== tenantId) {
    throw new Error(
      `FirebaseIdentityConfig: appName "${appName}" is already bound to a different tenantId; pass a distinct appName`,
    )
  }
  auth.tenantId = tenantId

  async function prepare(): Promise<Auth> {
    await ensurePersistence()
    auth.tenantId = tenantId
    return auth
  }

  async function handleOutcome(a: Auth, fn: () => Promise<{ user: User }>): Promise<SignInOutcome> {
    try {
      const cred = await fn()
      return { kind: 'signedIn', user: cred.user }
    } catch (err) {
      const code = (err as { code?: unknown } | null | undefined)?.code
      if (code !== 'auth/multi-factor-auth-required') throw err
      const resolver = getMultiFactorResolver(a, err as MultiFactorError)
      const totpHint = resolver.hints.find((h) => h.factorId === TotpMultiFactorGenerator.FACTOR_ID)
      if (!totpHint) {
        throw Object.assign(new Error('TOTP second factor is required'), { code: 'auth/unsupported-second-factor' })
      }
      return {
        kind: 'mfaRequired',
        totp: {
          async resolve(totpCode: string) {
            const assertion = TotpMultiFactorGenerator.assertionForSignIn(totpHint.uid, totpCode)
            const cred = await resolver.resolveSignIn(assertion)
            return cred.user
          },
        },
      }
    }
  }

  return {
    async ready() {
      const a = await prepare()
      await a.authStateReady()
      return a.currentUser
    },

    currentUser() {
      return auth.currentUser
    },

    async signIn(email: string, password: string): Promise<SignInOutcome> {
      const a = await prepare()
      return handleOutcome(a, () => signInWithEmailAndPassword(a, email, password))
    },

    async signInWithGoogle(): Promise<SignInOutcome> {
      const a = await prepare()
      const provider = new GoogleAuthProvider()
      provider.setCustomParameters({ prompt: 'select_account' })
      return handleOutcome(a, () => signInWithPopup(a, provider, browserPopupRedirectResolver))
    },

    async startTotpEnroll(user, issuer = 'Pico Aquatic'): Promise<TotpEnrollment> {
      const fbUser = user as User
      const mfaUser = multiFactor(fbUser)
      const session = await mfaUser.getSession()
      const secret = await TotpMultiFactorGenerator.generateSecret(session)
      const otpauthUri = secret.generateQrCodeUrl(encodeURIComponent(fbUser.email || fbUser.uid), encodeURIComponent(issuer))
      return {
        otpauthUri,
        secretKey: secret.secretKey,
        async finish(code: string) {
          const assertion = TotpMultiFactorGenerator.assertionForEnrollment(secret, code)
          await mfaUser.enroll(assertion, 'Authenticator')
          return fbUser
        },
      }
    },

    async sendPasswordReset(email: string): Promise<void> {
      const a = await prepare()
      await sendPasswordResetEmail(a, email)
    },

    async signOut(): Promise<void> {
      await signOut(auth)
    },
  }
}

/** convenience factory combining makeFirebaseDriver with makeIdentityLogin */
export function makeFirebaseLogin(cfg: FirebaseLoginConfig, deps?: IdentityLoginDeps) {
  return makeIdentityLogin(cfg, makeFirebaseDriver(cfg), deps)
}
