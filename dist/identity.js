// Google Cloud Identity Platform sign-in controller (frontend) and token verifier (backend).
// Dependency-free core: the browser Firebase SDK adapter lives in ./identity-firebase.ts so Node/Lambda/Cloud Run
// services importing makeIdentityVerifier never pull the Firebase Web SDK.
//
// Security rules enforced on both client and backend (aquarium/CLAUDE.md, infra/gcp/README.md):
//   - mandatory TOTP second factor (firebase.sign_in_second_factor === 'totp'), unless signed in via an explicitly
//     trusted federated provider in trustedMfaProviders (e.g. 'google.com') with email_verified === true
//   - strict tenant match (firebase.tenant === tenantId; rejects project-level and cross-tenant tokens)
//   - per-app group authorization via canOpen(allowedGroups, groups) from apps.ts
//   - ID token max age 15 min from iat (client forces refresh at 14 min; backend rejects > 15 min)
//   - interactive session max lifetime 8 h from auth_time (client logs out; backend rejects > 8 h)
//   - backend always verifies signature and revocation (checkRevoked = true)
//   - coarse client errors: never reveal whether an account exists, never expose raw server messages
import { canOpen } from "./apps.js";
import { decodeJwt } from "./oidc.js";
/** custom claim carrying operator groups on Identity Platform accounts */
export const GROUPS_CLAIM = 'groups';
/** max ID token age from iat: 15 minutes (Identity Platform tokens carry a 1 h exp) */
export const MAX_TOKEN_AGE_S = 15 * 60;
/** lead time before MAX_TOKEN_AGE_S or exp at which the client forces a token refresh */
export const TOKEN_REFRESH_MARGIN_S = 60;
/** max interactive session lifetime from auth_time: 8 hours (refresh tokens otherwise do not expire) */
export const MAX_SESSION_S = 8 * 60 * 60;
/** small tolerance for future iat/auth_time timestamps caused by minor clock drift */
export const CLOCK_SKEW_S = 60;
/** second-factor identifier issued by Identity Platform for TOTP */
export const TOTP_FACTOR = 'totp';
/** federated sign-in provider identifier for Google SSO */
export const GOOGLE_PROVIDER = 'google.com';
/** limits may only be tightened: values above the production maximum would weaken the 15 min / 8 h rules */
function assertLimit(value, max, name) {
    if (!Number.isFinite(value) || value <= 0)
        throw new Error(`Invalid ${name}: must be a positive finite number`);
    if (value > max)
        throw new Error(`Invalid ${name}: must not exceed ${max}`);
    return value;
}
const NON_FEDERATED_PROVIDERS = new Set(['password', 'anonymous', 'phone', 'custom']);
function normalizePolicy(policy) {
    const tenantId = policy.tenantId.trim();
    if (!tenantId)
        throw new Error('IdentityPolicy: tenantId must be non-empty');
    const trustedMfaProviders = policy.trustedMfaProviders
        ? policy.trustedMfaProviders.map((x) => x.trim()).filter(Boolean)
        : [];
    for (const provider of trustedMfaProviders) {
        if (NON_FEDERATED_PROVIDERS.has(provider)) {
            throw new Error(`IdentityPolicy: non-federated provider "${provider}" cannot bypass TOTP MFA`);
        }
    }
    return {
        tenantId,
        allowedGroups: policy.allowedGroups,
        requireMfa: policy.requireMfa !== false,
        trustedMfaProviders,
        maxTokenAgeS: assertLimit(policy.maxTokenAgeS ?? MAX_TOKEN_AGE_S, MAX_TOKEN_AGE_S, 'maxTokenAgeS'),
        maxSessionS: assertLimit(policy.maxSessionS ?? MAX_SESSION_S, MAX_SESSION_S, 'maxSessionS'),
    };
}
/** extracts operator groups from Identity Platform custom claims */
export function identityGroupsOf(claims) {
    const raw = claims?.[GROUPS_CLAIM];
    return Array.isArray(raw) ? raw.filter((x) => typeof x === 'string' && x.length > 0) : [];
}
function errorCodeOf(err) {
    const code = err?.code;
    return typeof code === 'string' ? code : '';
}
const SAFE_ERROR_CODE_RE = /^[A-Za-z0-9/_.:-]{1,64}$/;
const CREDENTIAL_ERROR_CODES = new Set([
    'auth/invalid-credential',
    'auth/user-not-found',
    'auth/wrong-password',
    'auth/invalid-email',
    'auth/user-disabled',
    'auth/admin-restricted-operation',
    'auth/account-exists-with-different-credential',
    // Returning a distinct message for weak passwords on sign-in would confirm that the account and password exist.
    'auth/password-does-not-meet-requirements',
    'auth/weak-password',
]);
const TOTP_ERROR_CODES = new Set([
    'auth/invalid-verification-code',
    'auth/missing-verification-code',
    'auth/code-expired',
]);
/** the pending first-factor proof or MFA enrollment is gone/disabled: the TOTP step cannot succeed, sign in again */
const TOTP_SESSION_EXPIRED_CODES = new Set([
    'auth/invalid-multi-factor-session',
    'auth/missing-multi-factor-session',
    'auth/multi-factor-info-not-found',
    'auth/missing-multi-factor-info',
    'auth/user-disabled',
    'auth/session-expired',
    'auth/requires-recent-login',
]);
const RESET_SILENT_CODES = new Set([
    'auth/user-not-found',
    'auth/invalid-email',
    'auth/user-disabled',
]);
const POPUP_CANCELLED_CODES = new Set([
    'auth/popup-closed-by-user',
    'auth/cancelled-popup-request',
]);
/** maps Firebase Auth errors to coarse LoginShell error codes; never exposes raw server messages */
export function mapIdentityError(err, context) {
    const code = errorCodeOf(err);
    if (code === 'auth/too-many-requests')
        return 'tooManyAttempts';
    if (code === 'auth/network-request-failed')
        return 'network';
    if (context === 'credentials' && CREDENTIAL_ERROR_CODES.has(code))
        return 'invalidCredentials';
    if (context === 'totp' && TOTP_ERROR_CODES.has(code))
        return 'invalidCode';
    return 'unknown';
}
/** validates Identity Platform token claims against MFA, tenant, group, iat, exp and auth_time policy */
export function validateIdentityClaims(claims, policy, nowMs = Date.now(), opts = {}) {
    const p = normalizePolicy(policy);
    if (typeof claims !== 'object' || claims === null || Array.isArray(claims)) {
        return { ok: false, reason: 'invalid_token' };
    }
    const nowS = nowMs / 1000;
    const uidClaim = typeof claims.uid === 'string' ? claims.uid.trim() : '';
    const subClaim = typeof claims.sub === 'string' ? claims.sub.trim() : '';
    if (uidClaim && subClaim && uidClaim !== subClaim) {
        return { ok: false, reason: 'invalid_token' };
    }
    const sub = uidClaim || subClaim;
    if (!sub)
        return { ok: false, reason: 'missing_subject' };
    const fb = typeof claims.firebase === 'object' && claims.firebase !== null
        ? claims.firebase
        : null;
    const signInProvider = typeof fb?.sign_in_provider === 'string' ? fb.sign_in_provider : '';
    if (p.requireMfa && fb?.sign_in_second_factor !== TOTP_FACTOR) {
        if (!signInProvider || !p.trustedMfaProviders.includes(signInProvider)) {
            return { ok: false, reason: 'no_mfa' };
        }
        if (claims.email_verified !== true) {
            return { ok: false, reason: 'email_not_verified' };
        }
    }
    if (fb?.tenant !== p.tenantId) {
        return { ok: false, reason: 'wrong_tenant' };
    }
    const groups = identityGroupsOf(claims);
    if (!groups.length)
        return { ok: false, reason: 'no_groups' };
    if (!canOpen(p.allowedGroups, groups))
        return { ok: false, reason: 'group_not_allowed' };
    const authTime = claims.auth_time;
    if (typeof authTime !== 'number' || !Number.isFinite(authTime)) {
        return { ok: false, reason: 'missing_auth_time' };
    }
    if (authTime > nowS + CLOCK_SKEW_S)
        return { ok: false, reason: 'future_auth_time' };
    if (nowS - authTime > p.maxSessionS)
        return { ok: false, reason: 'session_expired' };
    const iat = claims.iat;
    if (typeof iat !== 'number' || !Number.isFinite(iat)) {
        return { ok: false, reason: 'missing_iat' };
    }
    if (iat > nowS + CLOCK_SKEW_S)
        return { ok: false, reason: 'future_iat' };
    if (nowS - iat > p.maxTokenAgeS)
        return { ok: false, reason: 'token_too_old' };
    const exp = claims.exp;
    const requireExp = opts.requireExp !== false;
    if (requireExp || exp !== undefined) {
        if (typeof exp !== 'number' || !Number.isFinite(exp) || exp <= nowS) {
            return { ok: false, reason: 'token_expired' };
        }
    }
    const expiresAtS = typeof exp === 'number' && Number.isFinite(exp) ? exp : iat + p.maxTokenAgeS;
    return {
        ok: true,
        identity: {
            sub,
            email: typeof claims.email === 'string' ? claims.email : '',
            groups,
            authTimeS: authTime,
            issuedAtS: iat,
            expiresAtS,
        },
    };
}
/**
 * Decodes an ID token on the client (without signature check; backend verifies signature and revocation)
 * and enforces the same MFA, tenant, group, iat and auth_time policy before accepting a session.
 */
export function parseIdentitySession(idToken, policy, nowMs = Date.now()) {
    const parts = idToken.split('.');
    if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) {
        return { ok: false, reason: 'invalid_token' };
    }
    let claims;
    try {
        claims = decodeJwt(idToken);
    }
    catch {
        return { ok: false, reason: 'invalid_token' };
    }
    // a payload such as `null` or `42` decodes fine but is not a claims object; reject instead of throwing later
    if (typeof claims !== 'object' || claims === null || Array.isArray(claims)) {
        return { ok: false, reason: 'invalid_token' };
    }
    const res = validateIdentityClaims(claims, policy, nowMs, { requireExp: true });
    if (!('identity' in res))
        return { ok: false, reason: res.reason };
    const { sub, email, groups, authTimeS, issuedAtS, expiresAtS } = res.identity;
    return {
        ok: true,
        session: {
            idToken,
            sub,
            email,
            groups,
            authTime: authTimeS * 1000,
            issuedAt: issuedAtS * 1000,
            expiresAt: expiresAtS * 1000,
        },
    };
}
/**
 * Backend verifier for Identity Platform operator ID tokens (Cloud Run APIs).
 * Fail-closed: always checks signature and token revocation (checkRevoked = true), TOTP MFA, tenant ID,
 * per-app group membership, 15 min token age (iat) and 8 h session lifetime (auth_time).
 */
export function makeIdentityVerifier(verifier, opts) {
    const policy = normalizePolicy(opts);
    const now = opts.now ?? (() => Date.now());
    return async (token) => {
        if (!token) {
            opts.onReject?.({ reason: 'missing_token' });
            return null;
        }
        let decoded;
        try {
            decoded = await verifier.verifyIdToken(token, true);
        }
        catch (err) {
            const code = errorCodeOf(err);
            opts.onReject?.({ reason: SAFE_ERROR_CODE_RE.test(code) ? code : 'invalid_token' });
            return null;
        }
        const res = validateIdentityClaims(decoded, policy, now());
        if (!('identity' in res)) {
            const uid = typeof decoded?.uid === 'string' && decoded.uid.trim()
                ? decoded.uid.trim()
                : typeof decoded?.sub === 'string' && decoded.sub.trim()
                    ? decoded.sub.trim()
                    : undefined;
            opts.onReject?.({ ...(uid ? { uid } : {}), reason: res.reason });
            return null;
        }
        return { sub: res.identity.sub, email: res.identity.email, groups: res.identity.groups };
    };
}
/**
 * Frontend sign-in controller driving @supiik/pico-ui/LoginShell.vue over an IdentityDriver.
 * Holds any pending TOTP challenge only in closure memory, enforces 15 min token refresh and 8 h max session,
 * and signs out immediately if MFA, tenant or group policy is not met.
 */
export function makeIdentityLogin(cfg, driver, deps = {}) {
    const policy = normalizePolicy(cfg);
    const now = deps.now ?? (() => Date.now());
    const refreshMarginS = Math.min(TOKEN_REFRESH_MARGIN_S, policy.maxTokenAgeS / 2);
    let state = { step: 'credentials', busy: false, error: null, session: null, totpEnroll: null };
    let pendingTotp = null;
    let pendingEnroll = null;
    let opSeq = 0;
    let refreshing = null;
    const listeners = new Set();
    function setState(patch) {
        state = { ...state, ...patch };
        for (const listener of listeners)
            listener(state);
    }
    async function safeSignOut() {
        try {
            await driver.signOut();
        }
        catch { /* ignore sign-out transport errors so local state is still cleared */ }
    }
    function isSessionWithinLifetime(s) {
        const nowS = now() / 1000;
        const authS = s.authTime / 1000;
        return authS <= nowS + CLOCK_SKEW_S && nowS - authS <= policy.maxSessionS;
    }
    function isTokenFresh(s) {
        const nowS = now() / 1000;
        const iatS = s.issuedAt / 1000;
        const expS = s.expiresAt / 1000;
        return (iatS <= nowS + CLOCK_SKEW_S
            && nowS - iatS < policy.maxTokenAgeS - refreshMarginS
            && expS - refreshMarginS > nowS);
    }
    /** reads and validates the user's token; refreshes once if the cached token is older than maxTokenAgeS */
    async function acceptUser(user, allowRefresh) {
        let token;
        try {
            token = await user.getIdToken(false);
        }
        catch {
            return null;
        }
        let parsed = parseIdentitySession(token, policy, now());
        if (!('session' in parsed) && allowRefresh && (parsed.reason === 'token_too_old' || parsed.reason === 'token_expired')) {
            try {
                token = await user.getIdToken(true);
            }
            catch {
                return null;
            }
            parsed = parseIdentitySession(token, policy, now());
        }
        return 'session' in parsed ? parsed.session : null;
    }
    async function logout() {
        const previous = state.session;
        opSeq++;
        pendingTotp = null;
        pendingEnroll = null;
        refreshing = null;
        setState({ step: 'credentials', busy: false, error: null, session: null, totpEnroll: null });
        if (cfg.onLogout) {
            try {
                await cfg.onLogout(previous);
            }
            catch { /* best-effort server revocation */ }
        }
        await safeSignOut();
    }
    return {
        state() {
            return state;
        },
        subscribe(listener) {
            listeners.add(listener);
            return () => { listeners.delete(listener); };
        },
        /** restores an existing browser-session sign-in on startup, refreshing stale tokens if still within 8 h */
        async init() {
            const seq = ++opSeq;
            pendingTotp = null;
            pendingEnroll = null;
            setState({ busy: true, error: null, totpEnroll: null });
            try {
                const user = await driver.ready();
                if (seq !== opSeq)
                    return null;
                if (!user) {
                    setState({ busy: false, session: null });
                    return null;
                }
                const session = await acceptUser(user, true);
                if (seq !== opSeq)
                    return null;
                if (!session) {
                    await safeSignOut();
                    if (seq !== opSeq)
                        return null;
                    setState({ step: 'credentials', busy: false, error: null, session: null });
                    return null;
                }
                setState({ step: 'credentials', busy: false, error: null, session });
                return session;
            }
            catch {
                if (seq !== opSeq)
                    return null;
                await safeSignOut();
                if (seq !== opSeq)
                    return null;
                setState({ step: 'credentials', busy: false, error: null, session: null });
                return null;
            }
        },
        async submitCredentials(email, password) {
            if (state.busy)
                return null;
            const trimmed = email.trim();
            if (!trimmed || !password) {
                const hadEnroll = pendingEnroll !== null;
                pendingTotp = null;
                pendingEnroll = null;
                setState({ step: 'credentials', error: 'invalidCredentials', totpEnroll: null });
                if (hadEnroll)
                    void safeSignOut();
                return null;
            }
            const mustSignOut = state.session !== null || pendingEnroll !== null || driver.currentUser() !== null;
            const seq = ++opSeq;
            pendingTotp = null;
            pendingEnroll = null;
            refreshing = null;
            setState({ step: 'credentials', busy: true, error: null, session: null, totpEnroll: null });
            let signedInFirstFactor = false;
            try {
                if (mustSignOut)
                    await safeSignOut();
                if (seq !== opSeq)
                    return null;
                const outcome = await driver.signIn(trimmed, password);
                if (seq !== opSeq) {
                    if (outcome.kind === 'signedIn')
                        await safeSignOut();
                    return null;
                }
                if (outcome.kind === 'mfaRequired') {
                    pendingTotp = outcome.totp;
                    setState({ step: 'totp', busy: false, error: null });
                    return null;
                }
                signedInFirstFactor = true;
                const session = await acceptUser(outcome.user, false);
                if (seq !== opSeq) {
                    await safeSignOut();
                    return null;
                }
                if (!session) {
                    if (policy.requireMfa && driver.startTotpEnroll) {
                        let rawToken = '';
                        try {
                            rawToken = await outcome.user.getIdToken(false);
                        }
                        catch { /* fall through to sign-out */ }
                        const strictCheck = rawToken ? parseIdentitySession(rawToken, policy, now()) : null;
                        const noMfaCheck = rawToken ? parseIdentitySession(rawToken, { ...policy, requireMfa: false }, now()) : null;
                        if (strictCheck && !('session' in strictCheck) && strictCheck.reason === 'no_mfa' && noMfaCheck && 'session' in noMfaCheck) {
                            const enrollment = await driver.startTotpEnroll(outcome.user);
                            if (seq !== opSeq) {
                                await safeSignOut();
                                return null;
                            }
                            pendingEnroll = enrollment;
                            setState({
                                step: 'totpEnroll',
                                busy: false,
                                error: null,
                                session: null,
                                totpEnroll: { otpauthUri: enrollment.otpauthUri, secretKey: enrollment.secretKey },
                            });
                            return null;
                        }
                    }
                    await safeSignOut();
                    if (seq !== opSeq)
                        return null;
                    setState({ step: 'credentials', busy: false, error: 'invalidCredentials', session: null, totpEnroll: null });
                    return null;
                }
                setState({ step: 'credentials', busy: false, error: null, session, totpEnroll: null });
                return session;
            }
            catch (err) {
                if (signedInFirstFactor)
                    await safeSignOut();
                if (seq !== opSeq)
                    return null;
                setState({ step: 'credentials', busy: false, error: mapIdentityError(err, 'credentials'), session: null, totpEnroll: null });
                return null;
            }
        },
        async submitGoogle() {
            if (state.busy || !driver.signInWithGoogle)
                return null;
            const mustSignOut = state.session !== null || pendingEnroll !== null || driver.currentUser() !== null;
            const seq = ++opSeq;
            pendingTotp = null;
            pendingEnroll = null;
            refreshing = null;
            setState({ step: 'credentials', busy: true, error: null, session: null, totpEnroll: null });
            let signedInFirstFactor = false;
            try {
                if (mustSignOut)
                    await safeSignOut();
                if (seq !== opSeq)
                    return null;
                const outcome = await driver.signInWithGoogle();
                if (seq !== opSeq) {
                    if (outcome.kind === 'signedIn')
                        await safeSignOut();
                    return null;
                }
                if (outcome.kind === 'mfaRequired') {
                    pendingTotp = outcome.totp;
                    setState({ step: 'totp', busy: false, error: null });
                    return null;
                }
                signedInFirstFactor = true;
                const session = await acceptUser(outcome.user, false);
                if (seq !== opSeq) {
                    await safeSignOut();
                    return null;
                }
                if (!session) {
                    if (policy.requireMfa && driver.startTotpEnroll) {
                        let rawToken = '';
                        try {
                            rawToken = await outcome.user.getIdToken(false);
                        }
                        catch { /* fall through to sign-out */ }
                        const strictCheck = rawToken ? parseIdentitySession(rawToken, policy, now()) : null;
                        const noMfaCheck = rawToken ? parseIdentitySession(rawToken, { ...policy, requireMfa: false }, now()) : null;
                        if (strictCheck && !('session' in strictCheck) && strictCheck.reason === 'no_mfa' && noMfaCheck && 'session' in noMfaCheck) {
                            const enrollment = await driver.startTotpEnroll(outcome.user);
                            if (seq !== opSeq) {
                                await safeSignOut();
                                return null;
                            }
                            pendingEnroll = enrollment;
                            setState({
                                step: 'totpEnroll',
                                busy: false,
                                error: null,
                                session: null,
                                totpEnroll: { otpauthUri: enrollment.otpauthUri, secretKey: enrollment.secretKey },
                            });
                            return null;
                        }
                    }
                    await safeSignOut();
                    if (seq !== opSeq)
                        return null;
                    setState({ step: 'credentials', busy: false, error: 'invalidCredentials', session: null, totpEnroll: null });
                    return null;
                }
                setState({ step: 'credentials', busy: false, error: null, session, totpEnroll: null });
                return session;
            }
            catch (err) {
                if (signedInFirstFactor)
                    await safeSignOut();
                if (seq !== opSeq)
                    return null;
                if (POPUP_CANCELLED_CODES.has(errorCodeOf(err))) {
                    setState({ step: 'credentials', busy: false, error: null, session: null, totpEnroll: null });
                    return null;
                }
                setState({ step: 'credentials', busy: false, error: mapIdentityError(err, 'credentials'), session: null, totpEnroll: null });
                return null;
            }
        },
        async submitTotp(code) {
            if (state.busy)
                return null;
            const enrollment = pendingEnroll;
            const challenge = pendingTotp;
            if (!enrollment && !challenge) {
                setState({ step: 'credentials', error: 'unknown', totpEnroll: null });
                return null;
            }
            const step = enrollment ? 'totpEnroll' : 'totp';
            const normalized = code.replace(/\s+/g, '');
            if (!/^\d{6}$/.test(normalized)) {
                setState({ step, error: 'invalidCode' });
                return null;
            }
            const seq = ++opSeq;
            let factorConsumed = false;
            setState({ step, busy: true, error: null });
            try {
                let user;
                if (enrollment) {
                    user = await enrollment.finish(normalized);
                    factorConsumed = true;
                    if (seq !== opSeq) {
                        await safeSignOut();
                        return null;
                    }
                    pendingEnroll = null;
                    // Refresh token immediately after enrollment so sign_in_second_factor='totp' is present.
                    await user.getIdToken(true);
                }
                else {
                    user = await challenge.resolve(normalized);
                    factorConsumed = true;
                    if (seq !== opSeq) {
                        await safeSignOut();
                        return null;
                    }
                    pendingTotp = null;
                }
                const session = await acceptUser(user, false);
                if (seq !== opSeq) {
                    await safeSignOut();
                    return null;
                }
                if (!session) {
                    await safeSignOut();
                    if (seq !== opSeq)
                        return null;
                    setState({ step: 'credentials', busy: false, error: 'invalidCredentials', session: null, totpEnroll: null });
                    return null;
                }
                setState({ step: 'credentials', busy: false, error: null, session, totpEnroll: null });
                return session;
            }
            catch (err) {
                if (seq !== opSeq) {
                    if (enrollment !== null || factorConsumed)
                        await safeSignOut();
                    return null;
                }
                const codeStr = errorCodeOf(err);
                if (TOTP_SESSION_EXPIRED_CODES.has(codeStr) || factorConsumed) {
                    pendingTotp = null;
                    pendingEnroll = null;
                    if (enrollment !== null || factorConsumed)
                        await safeSignOut();
                    setState({
                        step: 'credentials',
                        busy: false,
                        error: factorConsumed ? mapIdentityError(err, 'totp') : 'unknown',
                        session: null,
                        totpEnroll: null,
                    });
                    return null;
                }
                setState({ busy: false, error: mapIdentityError(err, 'totp') });
                return null;
            }
        },
        async submitReset(email) {
            if (state.busy)
                return;
            const trimmed = email.trim();
            if (!trimmed)
                return;
            const hadEnroll = pendingEnroll !== null;
            const seq = ++opSeq;
            pendingTotp = null;
            pendingEnroll = null;
            setState({ step: 'reset', busy: true, error: null, totpEnroll: null });
            try {
                if (hadEnroll)
                    await safeSignOut();
                if (seq !== opSeq)
                    return;
                await driver.sendPasswordReset(trimmed);
                if (seq !== opSeq)
                    return;
                setState({ step: 'resetSent', busy: false, error: null });
            }
            catch (err) {
                if (seq !== opSeq)
                    return;
                if (RESET_SILENT_CODES.has(errorCodeOf(err))) {
                    setState({ step: 'resetSent', busy: false, error: null });
                    return;
                }
                setState({ busy: false, error: mapIdentityError(err, 'reset') });
            }
        },
        forgot() {
            if (state.busy)
                return;
            const hadEnroll = pendingEnroll !== null;
            opSeq++;
            pendingTotp = null;
            pendingEnroll = null;
            setState({ step: 'reset', error: null, totpEnroll: null });
            if (hadEnroll)
                void safeSignOut();
        },
        back() {
            if (state.busy)
                return;
            const hadEnroll = pendingEnroll !== null;
            opSeq++;
            pendingTotp = null;
            pendingEnroll = null;
            setState({ step: 'credentials', error: null, totpEnroll: null });
            if (hadEnroll)
                void safeSignOut();
        },
        /** current session, or null once the 8 h interactive session limit has elapsed (pure read; idToken()/init() perform sign-out) */
        current() {
            const s = state.session;
            if (!s || !isSessionWithinLifetime(s))
                return null;
            return s;
        },
        /**
         * Returns a valid ID token (< 15 min old, session <= 8 h), forcing a refresh once the token is 14 min old.
         * Signs out and returns null if the session expired, the token was revoked, or groups no longer permit access.
         */
        async idToken() {
            const s = state.session;
            if (!s)
                return null;
            const user = driver.currentUser();
            if (!user || !isSessionWithinLifetime(s)) {
                await logout();
                return null;
            }
            if (isTokenFresh(s))
                return s.idToken;
            if (!refreshing) {
                const seq = opSeq;
                let current = null;
                current = (async () => {
                    try {
                        const freshToken = await user.getIdToken(true);
                        if (seq !== opSeq)
                            return null;
                        const parsed = parseIdentitySession(freshToken, policy, now());
                        if (!('session' in parsed)) {
                            await logout();
                            return null;
                        }
                        setState({ session: parsed.session });
                        return parsed.session.idToken;
                    }
                    catch (err) {
                        // Preserve the local session across transient network blips so the next call can retry refresh;
                        // still return null (fail-closed) rather than handing out an unrefreshed >14 min token.
                        if (seq === opSeq && errorCodeOf(err) !== 'auth/network-request-failed')
                            await logout();
                        return null;
                    }
                    finally {
                        if (refreshing === current)
                            refreshing = null;
                    }
                })();
                refreshing = current;
            }
            return refreshing;
        },
        logout,
    };
}
