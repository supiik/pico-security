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
  status: 'active' | 'expired' | 'trial' | 'none'
  /** RRRR-MM-DD */
  validUntil?: string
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
