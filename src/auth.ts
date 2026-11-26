// Backend admin aplikácií (Lambda): operátor a jeho oprávnenia. Token už overila API Gateway (podpis, vydavateľ = operátorský pool,
// audience = klient tejto aplikácie); Lambda len prečíta nároky a rozhodne o konkrétnej akcii.
import type { Action, HttpEvent, Operator } from './contract.ts'

export type { Action, Operator }

export const SUPERADMIN = 'superadmin'
const ALL: Action[] = ['read', 'write', 'export', 'customers']

/**
 * Skupiny z nároku cognito:groups. API Gateway HTTP API posiela pole ako text „[a b]“,
 * pri priamom volaní (testy) môže prísť aj ako pole.
 */
export function parseGroups(raw: string | string[] | undefined): string[] {
  if (Array.isArray(raw)) return raw.filter(Boolean)
  if (!raw) return []
  const s = raw.trim()
  if (s.startsWith('[') && s.endsWith(']')) {
    const inner = s.slice(1, -1).trim()
    if (inner.startsWith('"')) {
      try {
        return (JSON.parse(s) as unknown[]).filter((x): x is string => typeof x === 'string')
      } catch { /* nižšie ako text */ }
    }
    return inner.split(/[\s,]+/).filter(Boolean)
  }
  return s.split(/[\s,]+/).filter(Boolean)
}

/** časť udalosti s nárokmi – stačí aj zjednodušený typ udalosti produktu */
export interface ClaimsEvent {
  requestContext?: { authorizer?: HttpEvent['requestContext']['authorizer']; [k: string]: unknown }
  [k: string]: unknown
}

/** operátor z overeného tokenu; null = chýbajú nároky (nemalo by nastať, API Gateway to nepustí) → 401 */
export function operatorFrom(event: ClaimsEvent): Operator | null {
  const c = event.requestContext?.authorizer?.jwt?.claims
  if (!c) return null
  const sub = typeof c.sub === 'string' ? c.sub : ''
  const email = typeof c.email === 'string' ? c.email : ''
  if (!sub) return null
  return { sub, email, groups: parseGroups(c['cognito:groups']) }
}

/** akcie podľa skupín: superadmin všetko, <produkt> všetko v produkte, <produkt>-support len čítanie */
export function actionsOf(groups: readonly string[], product: string): Action[] {
  if (groups.includes(SUPERADMIN)) return ALL
  const set = new Set<Action>()
  if (groups.includes(product)) for (const a of ['read', 'write', 'export'] as const) set.add(a)
  if (groups.includes(`${product}-support`)) set.add('read')
  return ALL.filter((a) => set.has(a))
}

export const can = (op: Operator, product: string, action: Action) => actionsOf(op.groups, product).includes(action)
