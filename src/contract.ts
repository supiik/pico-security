// Kontrakt medzi aquariom (rozcestník, CRM) a admin aplikáciami produktov + typy pre kontrolu oprávnení.
// Zmena tu = zmena vo všetkých aplikáciách (nová verzia balíka). Polia nemaž ani nepremenúvaj bez prechodu všetkých.

/** udalosť API Gateway HTTP API (payload 2.0) – len časti, ktoré používa kontrola oprávnení a smerovanie */
export interface HttpEvent {
  requestContext: {
    http: { method: string }
    /** pridá JWT autorizátor API Gateway po overení ID tokenu z operátorského poolu */
    authorizer?: { jwt?: { claims?: Record<string, string | string[] | undefined> } }
  }
  /** cesta bez fázy, napr. /audit */
  rawPath: string
  queryStringParameters?: Record<string, string | undefined>
  body?: string
  isBase64Encoded?: boolean
}

/** prihlásený operátor (z overeného tokenu) */
export interface Operator {
  sub: string
  email: string
  groups: string[]
}

/** akcie, na ktoré sa pýta kontrola oprávnení */
export type Action =
  | 'read' // čítanie zákazníkov a histórie
  | 'write' // zmeny v produkte (licencie, …)
  | 'export' // GDPR export a citlivé zostavy
  | 'customers' // údaje naprieč produktmi pre rozcestník: súhrn zákazníka, počty (len superadmin)

/** záznam histórie zásahov */
export interface AuditEntry {
  at: string
  /** e-mail operátora */
  who: string
  /** čo urobil, napr. license.create */
  action: string
  /** čoho sa to týka, napr. kľúč licencie alebo id zákazníka */
  target: string
  before?: unknown
  after?: unknown
}

/** súhrn zákazníka pre rozcestník – rovnaký kontrakt vo všetkých admin aplikáciách */
export interface CustomerSummary {
  product: string
  /** id zákazníka v produkte */
  id: string
  email: string
  /** napr. „rodinná licencia“, „škola“ */
  plan: string
  /** suspended = zablokované z CRM (POST /suspend) – prednosť pred ostatnými stavmi */
  status: 'active' | 'expired' | 'trial' | 'none' | 'suspended'
  /** RRRR-MM-DD */
  validUntil?: string
  /** kedy bol záznam zablokovaný (ISO 8601) – len pri status 'suspended' */
  suspendedAt?: string
  /** cesta v tejto admin aplikácii (za #), rozcestník ju doplní na celú adresu */
  path: string
}

/**
 * aktivácia produktu z CRM rozcestníka (POST /provision): admin aplikácia založí základný záznam zákazníka
 * v produkte (napr. organizáciu) a vráti jeho súhrn; nastavenia špecifické pre produkt sa doplnia v admin aplikácii
 */
export interface ProvisionInput {
  /** číslo zákazníka v CRM (C-0001) – do histórie zásahov, aby sa dalo dohľadať */
  customerId: string
  /** názov zákazníka (firma, škola, rodina…) */
  name: string
  /** kontaktný e-mail – produkt z neho môže urobiť prvého správcu */
  email?: string
}

/** výsledok aktivácie: súhrn nového záznamu + upozornenie, ak sa niečo nepodarilo celé */
export interface ProvisionResult {
  customer: CustomerSummary
  warning?: string
}

/**
 * zablokovanie (POST /suspend) a odblokovanie (POST /resume) zákazníka v produkte z CRM rozcestníka – len superadmin.
 * `refs` = id záznamov v produkte (CustomerSummary.id, odkazy v CRM). Produkt zablokovanie kontroluje pri každej
 * požiadavke (platí do sekúnd); dáta ostávajú. Dôvod je interný – do histórie zásahov, zákazníkovi sa neukazuje.
 */
export interface SuspendInput {
  customerId: string
  refs: string[]
  /** povinný pri /suspend */
  reason?: string
}

/** výsledok: ktoré záznamy sa zmenili (už zablokované/odblokované sa počítajú ako zmenené – operácia je idempotentná) */
export interface SuspendResult {
  changed: string[]
  notFound: string[]
}

/** kontrola vstupu /suspend a /resume (rovnaká vo všetkých admin aplikáciách); vráti chybu po slovensky alebo vstup */
export function parseSuspendInput(body: unknown, suspend: boolean): SuspendInput | string {
  const b = (body ?? {}) as Partial<SuspendInput>
  if (typeof b.customerId !== 'string' || !/^C-\d{4,}$/.test(b.customerId)) return 'Chýba číslo zákazníka (C-0001).'
  if (!Array.isArray(b.refs) || !b.refs.length || b.refs.length > 50 || !b.refs.every((r) => typeof r === 'string' && r.length <= 100)) {
    return 'Chýbajú záznamy na zablokovanie (refs).'
  }
  const reason = typeof b.reason === 'string' ? b.reason.trim().slice(0, 500) : ''
  if (suspend && !reason) return 'Chýba dôvod zablokovania.'
  return { customerId: b.customerId, refs: [...new Set(b.refs)], ...(reason ? { reason } : {}) }
}

/**
 * predĺženie platnosti (POST /extend) po zaplatení faktúry v CRM rozcestníka – len superadmin. `refs` = záznamy v produkte
 * (licencia, organizácia), `until` = nový koniec platnosti (YYYY-MM-DD). Produkt platnosť len predlžuje (kratšiu nemení)
 * a zapíše do histórie zásahov aj číslo faktúry. Opakované volanie s tou istou faktúrou nič nezmení (idempotentné).
 */
export interface ExtendInput {
  customerId: string
  refs: string[]
  until: string
  /** číslo faktúry (variabilný symbol) – do histórie zásahov */
  invoice: string
}

/** výsledok: predĺžené (aj tie, ktoré už platili aspoň do `until`) a nenájdené záznamy */
export interface ExtendResult {
  changed: string[]
  notFound: string[]
}

/** kontrola vstupu /extend (rovnaká vo všetkých admin aplikáciách); vráti chybu po slovensky alebo vstup */
export function parseExtendInput(body: unknown, today: string): ExtendInput | string {
  const b = (body ?? {}) as Partial<ExtendInput>
  if (typeof b.customerId !== 'string' || !/^C-\d{4,}$/.test(b.customerId)) return 'Chýba číslo zákazníka (C-0001).'
  if (!Array.isArray(b.refs) || !b.refs.length || b.refs.length > 50 || !b.refs.every((r) => typeof r === 'string' && r.length <= 100)) {
    return 'Chýbajú záznamy na predĺženie (refs).'
  }
  if (typeof b.until !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(b.until) || Number.isNaN(Date.parse(b.until))) return 'Neplatný dátum platnosti.'
  if (b.until < today) return 'Nová platnosť je v minulosti.'
  if (typeof b.invoice !== 'string' || !/^\d{1,10}$/.test(b.invoice)) return 'Chýba číslo faktúry.'
  return { customerId: b.customerId, refs: [...new Set(b.refs)], until: b.until, invoice: b.invoice }
}

/** počty zákazníkov produktu pre rozcestník – rovnaký kontrakt vo všetkých admin aplikáciách; len súhrnné čísla */
export interface ProductStats {
  product: string
  /** mesiac RRRR-MM, za ktorý sa počítajú noví zákazníci */
  month: string
  customers: {
    /** všetci zákazníci (napr. aktivované licencie) */
    total: number
    /** s platným predplatným / licenciou k dnešku */
    active: number
    /** pribudli v danom mesiaci */
    new: number
  }
  /** voliteľné rozdelenie počtu aktívnych, napr. { 'rodinné licencie': 12, 'školy': 2 } */
  breakdown?: Record<string, number>
}
