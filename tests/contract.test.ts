import { describe, expect, it } from 'vitest'
import { parseSuspendInput } from '../src/contract.ts'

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
