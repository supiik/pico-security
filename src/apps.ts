// Prepínač admin aplikácií: zoznam z aquarium (SSM /aquarium/<vetva>/apps) a pravidlo, kto kam smie.
// Používa ho aquarium (pretoken Lambda, rozcestník) aj všetky admin aplikácie – jediné miesto s týmto pravidlom.

export interface AppLink {
  id: string
  name: string
  url: string
  groups: string[]
  /** vie aktivovať produkt z CRM (POST /provision) */
  provision?: boolean
  /** ikona (názov z iconNames.ts) */
  icon?: string
  /** používateľská aplikácia produktu */
  product?: { name: string; icon?: string; url: string }
}

export const SUPERADMIN = 'superadmin'

export function canOpen(allowed: readonly string[], groups: readonly string[]): boolean {
  if (!groups.length) return false
  if (groups.includes(SUPERADMIN)) return true
  if (allowed.includes('*')) return true
  return allowed.some((g) => groups.includes(g))
}

export function parseApps(json: string | undefined): AppLink[] {
  try {
    const list = JSON.parse(json || '[]') as unknown
    if (!Array.isArray(list)) return []
    return list.filter((a): a is AppLink =>
      typeof a?.id === 'string' && typeof a?.name === 'string' && typeof a?.url === 'string' && Array.isArray(a?.groups))
  } catch {
    return []
  }
}

/** aplikácie do prepínača: kam operátor smie, bez tejto aplikácie a bez rozcestníka (ten má vlastný odkaz) */
export const switchable = (apps: AppLink[], groups: readonly string[], currentId: string) =>
  apps.filter((a) => a.id !== currentId && a.id !== 'portal' && canOpen(a.groups, groups))
