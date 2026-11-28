import { describe, expect, it } from 'vitest'
import { parseExtendInput, parseSuspendInput } from '../src/contract.ts'

describe('parseSuspendInput', () => {
  it('zablokovanie vyžaduje zákazníka, záznamy a dôvod', () => {
    expect(parseSuspendInput({ customerId: 'C-0001', refs: ['a', 'a', 'b'], reason: ' porušenie ' }, true))
      .toEqual({ customerId: 'C-0001', refs: ['a', 'b'], reason: 'porušenie' })
    expect(parseSuspendInput({ customerId: 'C-0001', refs: ['a'] }, true)).toMatch(/dôvod/)
    expect(parseSuspendInput({ customerId: 'X', refs: ['a'], reason: 'x' }, true)).toMatch(/C-0001/)
    expect(parseSuspendInput({ customerId: 'C-0001', refs: [] }, false)).toMatch(/refs/)
    expect(parseSuspendInput({ customerId: 'C-0001', refs: ['a'] }, false)).toEqual({ customerId: 'C-0001', refs: ['a'] })
  })
})

describe('parseExtendInput', () => {
  const ok = { customerId: 'C-0001', refs: ['a', 'a', 'b'], until: '2027-08-31', invoice: '2026001' }
  it('platný vstup, refs bez duplicít', () => {
    expect(parseExtendInput(ok, '2026-11-28')).toEqual({ ...ok, refs: ['a', 'b'] })
  })
  it('chyby', () => {
    expect(parseExtendInput({ ...ok, customerId: 'X' }, '2026-11-28')).toMatch(/zákazníka/)
    expect(parseExtendInput({ ...ok, refs: [] }, '2026-11-28')).toMatch(/refs/)
    expect(parseExtendInput({ ...ok, until: '31.8.2027' }, '2026-11-28')).toMatch(/dátum/)
    expect(parseExtendInput({ ...ok, until: '2026-01-01' }, '2026-11-28')).toMatch(/minulosti/)
    expect(parseExtendInput({ ...ok, invoice: 'F-1' }, '2026-11-28')).toMatch(/faktúry/)
  })
})
