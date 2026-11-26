import { describe, expect, it } from 'vitest'
import { canOpen, parseApps, switchable } from '../src/apps.ts'

const apps = parseApps(JSON.stringify([
  { id: 'portal', name: 'Rozcestník', url: 'https://p', groups: ['*'] },
  { id: 'sharpn', name: 'Sharpn admin', url: 'https://s', groups: ['sharpn', 'sharpn-support'] },
  { id: 'orgasm', name: 'Orgasm admin', url: 'https://o', groups: ['orgasm'] },
  { id: 'zle' },
]))

describe('prepínač aplikácií', () => {
  it('parseApps vynechá neúplné záznamy a zlý JSON', () => {
    expect(apps.map((a) => a.id)).toEqual(['portal', 'sharpn', 'orgasm'])
    expect(parseApps('{')).toEqual([])
  })
  it('ukáže len aplikácie, kam operátor smie, bez seba a rozcestníka', () => {
    expect(switchable(apps, ['sharpn'], 'template').map((a) => a.id)).toEqual(['sharpn'])
    expect(switchable(apps, ['superadmin'], 'sharpn').map((a) => a.id)).toEqual(['orgasm'])
  })
  it('canOpen rovnako ako v aquarium', () => {
    expect(canOpen(['*'], [])).toBe(false)
    expect(canOpen(['orgasm'], ['sharpn'])).toBe(false)
  })
})
