// Režim ukážkových dát (pico-mock) – LEN pre lokálny vývoj (`npm run dev:mock`), nikdy do produkčného buildu.
// Aplikácia ho zapína len pri `import.meta.env.VITE_MOCK` (vite --mode mock + .env.mock); produkčný build ho vynechá
// (balík má sideEffects: false) a test v aplikácii overí, že v dist/ nie je reťazec „pico-mock“.
//  - makeMockOidc: rovnaké rozhranie ako makeOidc, ale bez prihlasovacej stránky – „prihlásený“ je zvolený ukážkový účet
//  - installMockFetch: odpovede na vymyslené adresy (https://*.mock) z funkcií v prehliadači; ostatné požiadavky idú ďalej
// Token je nepodpísaný JWT s nárokmi účtu (email, sub, cognito:groups) – skutočný server by ho nikdy neprijal.
import { decodeJwt } from "./oidc.js";
export const MOCK_MARKER = 'pico-mock';
const b64 = (o) => btoa(unescape(encodeURIComponent(JSON.stringify(o)))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
/** nepodpísaný JWT („alg: none“) s nárokmi ukážkového účtu */
export function mockToken(role) {
    const claims = { iss: `https://${MOCK_MARKER}`, sub: `mock-${role.id}`, email: role.email, 'cognito:groups': role.groups, exp: 4102444800, ...role.claims };
    return `${b64({ alg: 'none', typ: 'JWT' })}.${b64(claims)}.`;
}
const roleKey = (name) => `${MOCK_MARKER}-role-${name}`;
const outKey = (name) => `${MOCK_MARKER}-out-${name}`;
/** zvolený ukážkový účet (localStorage, prežije obnovenie); bez voľby prvý zo zoznamu */
export function mockRole(roles, name = 'operator') {
    let id = null;
    try {
        id = localStorage.getItem(roleKey(name));
    }
    catch { /* bez úložiska */ }
    return roles.find((r) => r.id === id) ?? roles[0];
}
/** prepne ukážkový účet a obnoví stránku (aplikácia začne odznova s novou rolou) */
export function setMockRole(id, name = 'operator') {
    try {
        localStorage.setItem(roleKey(name), id);
        sessionStorage.removeItem(outKey(name));
    }
    catch { /* bez úložiska */ }
    location.reload();
}
/** náhrada makeOidc: prihlásenie bez prihlasovacej stránky; odhlásenie len skryje reláciu v tejto karte */
export function makeMockOidc(roles, name = 'operator') {
    if (!roles.length)
        throw new Error('makeMockOidc: chýbajú ukážkové účty');
    const signedOut = () => {
        try {
            return sessionStorage.getItem(outKey(name)) === '1';
        }
        catch {
            return false;
        }
    };
    const session = () => {
        if (signedOut())
            return null;
        const r = mockRole(roles, name);
        const t = mockToken(r);
        return { idToken: t, accessToken: t, refreshToken: '', expiresAt: 4102444800_000, email: r.email, groups: r.groups };
    };
    return {
        async login(returnTo = '') {
            try {
                sessionStorage.removeItem(outKey(name));
            }
            catch { /* bez úložiska */ }
            location.assign(`${location.pathname}${returnTo ? `#${returnTo}` : ''}`);
            location.reload();
        },
        hasPendingLogin: () => false,
        handleCallback: async () => null,
        current: session,
        idToken: async () => session()?.idToken ?? null,
        logout() {
            try {
                sessionStorage.setItem(outKey(name), '1');
            }
            catch { /* bez úložiska */ }
            location.reload();
        },
    };
}
/**
 * Nahradí window.fetch: požiadavky na pôvod zo `routes` (napr. https://crm.mock) vybaví funkcia v prehliadači,
 * ostatné idú normálne do siete. `delayMs` = umelé čakanie, aby boli vidieť spinnery.
 */
export function installMockFetch(routes, opts = {}) {
    const real = globalThis.fetch.bind(globalThis);
    const delay = opts.delayMs ?? 250;
    globalThis.fetch = async (input, init) => {
        const req = input instanceof Request ? input : null;
        const url = new URL(req ? req.url : String(input), location.href);
        const handler = routes[url.origin];
        if (!handler)
            return real(input, init);
        const headers = new Headers(init?.headers ?? req?.headers);
        const auth = headers.get('authorization')?.replace(/^Bearer\s+/i, '');
        let claims = null;
        try {
            claims = auth ? decodeJwt(auth) : null;
        }
        catch {
            claims = null;
        }
        const raw = typeof init?.body === 'string' ? init.body : req ? await req.text() : '';
        let body = null;
        try {
            body = raw ? JSON.parse(raw) : null;
        }
        catch {
            body = raw;
        }
        await new Promise((r) => setTimeout(r, delay));
        let res;
        try {
            res = await handler({ method: (init?.method ?? req?.method ?? 'GET').toUpperCase(), path: url.pathname, query: url.searchParams, body, claims });
        }
        catch (e) {
            console.error(`[${MOCK_MARKER}]`, e);
            res = { status: 500, body: { error: 'Chyba ukážkového servera' } };
        }
        res ??= { status: 404, body: { error: 'Neznáma cesta (ukážkové dáta)' } };
        return new Response(JSON.stringify(res.body), { status: res.status, headers: { 'content-type': 'application/json' } });
    };
}
/** skupiny z nárokov ukážkového tokenu */
export const claimGroups = (c) => Array.isArray(c?.['cognito:groups']) ? c['cognito:groups'].filter((x) => typeof x === 'string') : [];
/**
 * Lambda za HTTP API ako ukážkový server: požiadavku prevedie na udalosť (nároky ako z JWT autorizátora –
 * skupiny ako text „[a b]“, presne ako ich posiela API Gateway) a odpoveď späť. Bez tokenu 401 ako autorizátor.
 */
export function lambdaRoute(handler) {
    return async (r) => {
        if (!r.claims)
            return { status: 401, body: { message: 'Unauthorized' } };
        const claims = {};
        for (const [k, v] of Object.entries(r.claims))
            claims[k] = Array.isArray(v) ? `[${v.join(' ')}]` : String(v);
        const res = await handler({
            rawPath: r.path,
            queryStringParameters: Object.fromEntries(r.query),
            ...(r.body === null ? {} : { body: typeof r.body === 'string' ? r.body : JSON.stringify(r.body) }),
            isBase64Encoded: false,
            requestContext: { http: { method: r.method, path: r.path }, authorizer: { jwt: { claims } } },
        });
        let body = null;
        try {
            body = res.body ? JSON.parse(res.body) : null;
        }
        catch {
            body = res.body;
        }
        return { status: res.statusCode, body };
    };
}
/** ukážkoví operátori admin aplikácie produktu: superadmin, všetko, len čítanie, bez prístupu */
export function adminMockRoles(product) {
    return [
        { id: 'superadmin', label: 'Superadmin', email: 'superadmin@aquarium.example', groups: ['superadmin'] },
        { id: product, label: `${product} (všetko)`, email: `${product}@aquarium.example`, groups: [product] },
        { id: `${product}-support`, label: `${product}-support (čítanie)`, email: 'podpora@aquarium.example', groups: [`${product}-support`] },
        { id: 'none', label: 'Bez prístupu', email: 'novy@aquarium.example', groups: [] },
    ];
}
