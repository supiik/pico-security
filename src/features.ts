// Framework-agnostic Firebase Remote Config feature flags client (@supiik/pico-security/features).
// Separate subpath export so backend/AWS consumers never import the Firebase Web SDK.

export type FeatureFlagMap = Record<string, boolean>

const DEFAULT_FETCH_TIMEOUT_MS = 4000
const DEFAULT_MIN_FETCH_INTERVAL_MS = 3_600_000

export interface FeatureEnv {
  readonly VITE_MOCK?: string
  readonly VITE_IDENTITY_API_KEY?: string
  readonly VITE_IDENTITY_AUTH_DOMAIN?: string
  readonly VITE_IDENTITY_PROJECT_ID?: string
  readonly VITE_FIREBASE_APP_ID?: string
}

export interface RemoteConfigSetup {
  apiKey: string
  projectId: string
  appId: string
  authDomain?: string
}

export interface RemoteLoadOptions {
  /** Override fetch timeout in milliseconds (default 4000). */
  fetchTimeoutMillis?: number
  /** Override minimum fetch interval in milliseconds (default 3600000, or 0 when dev=true). */
  minimumFetchIntervalMillis?: number
  /** Set true in local development to allow immediate Remote Config fetches. */
  dev?: boolean
}

export type RemoteFlagLoader<T extends FeatureFlagMap> = (
  setup: RemoteConfigSetup,
  defaults: Readonly<T>,
  options?: RemoteLoadOptions,
) => Promise<Partial<T>>

/** Resolve Firebase Remote Config settings from Vite env; returns null in mock mode or when incomplete. */
export function resolveRemoteConfigEnv(env: FeatureEnv): RemoteConfigSetup | null {
  if (env.VITE_MOCK) return null
  const apiKey = env.VITE_IDENTITY_API_KEY?.trim() || ''
  const projectId = env.VITE_IDENTITY_PROJECT_ID?.trim() || ''
  const appId = env.VITE_FIREBASE_APP_ID?.trim() || ''
  if (!apiKey || !projectId || !appId) return null
  const authDomain = env.VITE_IDENTITY_AUTH_DOMAIN?.trim() || undefined
  return { apiKey, projectId, appId, ...(authDomain ? { authDomain } : {}) }
}

/** Default loader using Firebase Web SDK (`firebase/app` + `firebase/remote-config`). */
export async function loadFirebaseRemoteFlags<T extends FeatureFlagMap>(
  setup: RemoteConfigSetup,
  defaults: Readonly<T>,
  options?: RemoteLoadOptions,
): Promise<Partial<T>> {
  const { getApp, getApps, initializeApp } = await import('firebase/app')
  const { fetchAndActivate, getBoolean, getRemoteConfig } = await import('firebase/remote-config')

  const app = getApps().length > 0
    ? getApp()
    : initializeApp({
      apiKey: setup.apiKey,
      projectId: setup.projectId,
      appId: setup.appId,
      ...(setup.authDomain ? { authDomain: setup.authDomain } : {}),
    })

  const remoteConfig = getRemoteConfig(app)
  remoteConfig.settings = {
    fetchTimeoutMillis: options?.fetchTimeoutMillis ?? DEFAULT_FETCH_TIMEOUT_MS,
    minimumFetchIntervalMillis: options?.minimumFetchIntervalMillis
      ?? (options?.dev ? 0 : DEFAULT_MIN_FETCH_INTERVAL_MS),
  }
  remoteConfig.defaultConfig = { ...defaults }

  await fetchAndActivate(remoteConfig)
  const resolved: Partial<T> = {}
  for (const key of Object.keys(defaults) as Array<keyof T & string>) {
    resolved[key] = getBoolean(remoteConfig, key) as T[typeof key]
  }
  return resolved
}

export interface FeatureClient<T extends FeatureFlagMap> {
  getFlags: () => Readonly<T>
  isEnabled: (key: keyof T & string) => boolean
  init: () => Promise<void>
}

/** Create an isolated, fail-safe feature flag client with typed local defaults. */
export function createFeatureClient<T extends FeatureFlagMap>(
  defaults: Readonly<T>,
  options?: {
    env?: FeatureEnv
    loader?: RemoteFlagLoader<T>
    loadOptions?: RemoteLoadOptions
    onUpdate?: (flags: Readonly<T>) => void
  },
): FeatureClient<T> {
  const state: T = { ...defaults }
  const env = options?.env ?? {}
  const loader = options?.loader ?? loadFirebaseRemoteFlags
  let initialized = false

  async function init(): Promise<void> {
    if (initialized) return
    initialized = true
    const setup = resolveRemoteConfigEnv(env)
    if (!setup) return

    try {
      const remote = await loader(setup, defaults, options?.loadOptions)
      let changed = false
      for (const key of Object.keys(defaults) as Array<keyof T & string>) {
        const value = remote[key]
        if (typeof value === 'boolean' && state[key] !== value) {
          state[key] = value as T[typeof key]
          changed = true
        }
      }
      if (changed) {
        options?.onUpdate?.({ ...state })
      }
    } catch {
      // Fail-safe: keep defaults when Remote Config is unreachable or misconfigured.
    }
  }

  return {
    getFlags: () => ({ ...state }),
    isEnabled: (key: keyof T & string) => Boolean(state[key]),
    init,
  }
}
