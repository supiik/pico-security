// Prepínač admin aplikácií: zoznam z aquarium (SSM /aquarium/<vetva>/apps) a pravidlo, kto kam smie.
// Používa ho aquarium (pretoken Lambda, rozcestník) aj všetky admin aplikácie – jediné miesto s týmto pravidlom.
export const SUPERADMIN = 'superadmin';
export function canOpen(allowed, groups) {
    if (!groups.length)
        return false;
    if (groups.includes(SUPERADMIN))
        return true;
    if (allowed.includes('*'))
        return true;
    return allowed.some((g) => groups.includes(g));
}
export function parseApps(json) {
    try {
        const list = JSON.parse(json || '[]');
        if (!Array.isArray(list))
            return [];
        return list.filter((a) => typeof a?.id === 'string' && typeof a?.name === 'string' && typeof a?.url === 'string' && Array.isArray(a?.groups));
    }
    catch {
        return [];
    }
}
/** aplikácie do prepínača: kam operátor smie, bez tejto aplikácie a bez rozcestníka (ten má vlastný odkaz) */
export const switchable = (apps, groups, currentId) => apps.filter((a) => a.id !== currentId && a.id !== 'portal' && canOpen(a.groups, groups));
