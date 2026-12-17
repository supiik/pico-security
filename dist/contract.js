// Kontrakt medzi aquariom (rozcestník, CRM) a admin aplikáciami produktov + typy pre kontrolu oprávnení.
// Zmena tu = zmena vo všetkých aplikáciách (nová verzia balíka). Polia nemaž ani nepremenúvaj bez prechodu všetkých.
/** kontrola vstupu /suspend a /resume (rovnaká vo všetkých admin aplikáciách); vráti chybu po slovensky alebo vstup */
export function parseSuspendInput(body, suspend) {
    const b = (body ?? {});
    if (typeof b.customerId !== 'string' || !/^C-\d{4,}$/.test(b.customerId))
        return 'Chýba číslo zákazníka (C-0001).';
    if (!Array.isArray(b.refs) || !b.refs.length || b.refs.length > 50 || !b.refs.every((r) => typeof r === 'string' && r.length <= 100)) {
        return 'Chýbajú záznamy na zablokovanie (refs).';
    }
    const reason = typeof b.reason === 'string' ? b.reason.trim().slice(0, 500) : '';
    if (suspend && !reason)
        return 'Chýba dôvod zablokovania.';
    return { customerId: b.customerId, refs: [...new Set(b.refs)], ...(reason ? { reason } : {}) };
}
/** kontrola vstupu /extend (rovnaká vo všetkých admin aplikáciách); vráti chybu po slovensky alebo vstup */
export function parseExtendInput(body, today) {
    const b = (body ?? {});
    if (typeof b.customerId !== 'string' || !/^C-\d{4,}$/.test(b.customerId))
        return 'Chýba číslo zákazníka (C-0001).';
    if (!Array.isArray(b.refs) || !b.refs.length || b.refs.length > 50 || !b.refs.every((r) => typeof r === 'string' && r.length <= 100)) {
        return 'Chýbajú záznamy na predĺženie (refs).';
    }
    if (typeof b.until !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(b.until) || Number.isNaN(Date.parse(b.until)))
        return 'Neplatný dátum platnosti.';
    if (b.until < today)
        return 'Nová platnosť je v minulosti.';
    if (typeof b.invoice !== 'string' || !/^\d{1,10}$/.test(b.invoice))
        return 'Chýba číslo faktúry.';
    return { customerId: b.customerId, refs: [...new Set(b.refs)], until: b.until, invoice: b.invoice };
}
/** kontrola vstupu /intake; vráti chybu po slovensky alebo vstup */
export function parseIntakeInput(body) {
    const b = (body ?? {});
    const str = (v, max) => (typeof v === 'string' ? v.trim() : '').slice(0, max);
    const app = str(b.app, 40);
    if (!/^[a-z0-9-]{1,40}$/.test(app))
        return 'Neplatná aplikácia.';
    const ref = str(b.ref, 100);
    if (!ref)
        return 'Chýba záznam v produkte (ref).';
    const path = str(b.path, 200);
    if (!/^[A-Za-z0-9/_.-]{0,200}$/.test(path))
        return 'Neplatná cesta.';
    const name = str(b.name, 200);
    if (!name)
        return 'Chýba názov zákazníka.';
    const email = str(b.email, 200).toLowerCase();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))
        return 'Neplatný e-mail.';
    const label = str(b.label, 200);
    const contactName = str(b.contactName, 200);
    const phone = str(b.phone, 30);
    if (phone && !/^\+?[0-9 ()/-]{3,30}$/.test(phone))
        return 'Neplatný telefón.';
    return { app, ref, path, name, email, ...(label ? { label } : {}), ...(contactName ? { contactName } : {}), ...(phone ? { phone } : {}) };
}
const SEARCH_EMAIL = /^[^\s@]{1,64}@[^\s@]{1,190}\.[^\s@]{2,63}$/;
/**
 * Validates POST /v1/customers/search body; returns error string or normalized input.
 * Callers must not log the returned email (PII).
 */
export function parseCustomerSearchInput(body) {
    const b = (body ?? {});
    const email = typeof b.email === 'string' ? b.email.trim().toLowerCase() : '';
    if (email.length > 254 || !SEARCH_EMAIL.test(email))
        return 'Invalid email address.';
    return { email };
}
