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
