// Framework-agnostic Firebase Remote Config feature flags client (@supiik/pico-security/features).
// Separate subpath export so backend/AWS consumers never import the Firebase Web SDK.
const DEFAULT_FETCH_TIMEOUT_MS = 4000;
const DEFAULT_MIN_FETCH_INTERVAL_MS = 3_600_000;
/** Resolve Firebase Remote Config settings from Vite env; returns null in mock mode or when incomplete. */
export function resolveRemoteConfigEnv(env) {
    if (env.VITE_MOCK)
        return null;
    const apiKey = env.VITE_IDENTITY_API_KEY?.trim() || '';
    const projectId = env.VITE_IDENTITY_PROJECT_ID?.trim() || '';
    const appId = env.VITE_FIREBASE_APP_ID?.trim() || '';
    if (!apiKey || !projectId || !appId)
        return null;
    const authDomain = env.VITE_IDENTITY_AUTH_DOMAIN?.trim() || undefined;
    return { apiKey, projectId, appId, ...(authDomain ? { authDomain } : {}) };
}
/** Default loader using Firebase Web SDK (`firebase/app` + `firebase/remote-config`). */
export async function loadFirebaseRemoteFlags(setup, defaults, options) {
    const { getApp, getApps, initializeApp } = await import('firebase/app');
    const { fetchAndActivate, getBoolean, getRemoteConfig } = await import('firebase/remote-config');
    const app = getApps().length > 0
        ? getApp()
        : initializeApp({
            apiKey: setup.apiKey,
            projectId: setup.projectId,
            appId: setup.appId,
            ...(setup.authDomain ? { authDomain: setup.authDomain } : {}),
        });
    const remoteConfig = getRemoteConfig(app);
    remoteConfig.settings = {
        fetchTimeoutMillis: options?.fetchTimeoutMillis ?? DEFAULT_FETCH_TIMEOUT_MS,
        minimumFetchIntervalMillis: options?.minimumFetchIntervalMillis
            ?? (options?.dev ? 0 : DEFAULT_MIN_FETCH_INTERVAL_MS),
    };
    remoteConfig.defaultConfig = { ...defaults };
    await fetchAndActivate(remoteConfig);
    const resolved = {};
    for (const key of Object.keys(defaults)) {
        resolved[key] = getBoolean(remoteConfig, key);
    }
    return resolved;
}
/** Create an isolated, fail-safe feature flag client with typed local defaults. */
export function createFeatureClient(defaults, options) {
    const state = { ...defaults };
    const env = options?.env ?? {};
    const loader = options?.loader ?? loadFirebaseRemoteFlags;
    let initialized = false;
    async function init() {
        if (initialized)
            return;
        initialized = true;
        const setup = resolveRemoteConfigEnv(env);
        if (!setup)
            return;
        try {
            const remote = await loader(setup, defaults, options?.loadOptions);
            let changed = false;
            for (const key of Object.keys(defaults)) {
                const value = remote[key];
                if (typeof value === 'boolean' && state[key] !== value) {
                    state[key] = value;
                    changed = true;
                }
            }
            if (changed) {
                options?.onUpdate?.({ ...state });
            }
        }
        catch {
            // Fail-safe: keep defaults when Remote Config is unreachable or misconfigured.
        }
    }
    return {
        getFlags: () => ({ ...state }),
        isEnabled: (key) => Boolean(state[key]),
        init,
    };
}
