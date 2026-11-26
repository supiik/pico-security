export const SUPERADMIN = 'superadmin';
const ALL = ['read', 'write', 'export', 'customers'];
/**
 * Skupiny z nároku cognito:groups. API Gateway HTTP API posiela pole ako text „[a b]“,
 * pri priamom volaní (testy) môže prísť aj ako pole.
 */
export function parseGroups(raw) {
    if (Array.isArray(raw))
        return raw.filter(Boolean);
    if (!raw)
        return [];
    const s = raw.trim();
    if (s.startsWith('[') && s.endsWith(']')) {
        const inner = s.slice(1, -1).trim();
        if (inner.startsWith('"')) {
            try {
                return JSON.parse(s).filter((x) => typeof x === 'string');
            }
            catch { /* nižšie ako text */ }
        }
        return inner.split(/[\s,]+/).filter(Boolean);
    }
    return s.split(/[\s,]+/).filter(Boolean);
}
/** operátor z overeného tokenu; null = chýbajú nároky (nemalo by nastať, API Gateway to nepustí) → 401 */
export function operatorFrom(event) {
    const c = event.requestContext?.authorizer?.jwt?.claims;
    if (!c)
        return null;
    const sub = typeof c.sub === 'string' ? c.sub : '';
    const email = typeof c.email === 'string' ? c.email : '';
    if (!sub)
        return null;
    return { sub, email, groups: parseGroups(c['cognito:groups']) };
}
/** akcie podľa skupín: superadmin všetko, <produkt> všetko v produkte, <produkt>-support len čítanie */
export function actionsOf(groups, product) {
    if (groups.includes(SUPERADMIN))
        return ALL;
    const set = new Set();
    if (groups.includes(product))
        for (const a of ['read', 'write', 'export'])
            set.add(a);
    if (groups.includes(`${product}-support`))
        set.add('read');
    return ALL.filter((a) => set.has(a));
}
export const can = (op, product, action) => actionsOf(op.groups, product).includes(action);
