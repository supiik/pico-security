import { describe, expect, it } from 'vitest'
import { actionsOf, operatorFrom, parseGroups } from '../src/auth.ts'
import type { HttpEvent } from '../src/contract.ts'

describe('parseGroups', () => {
  it('text z API Gateway „[a b]“', () => {
    expect(parseGroups('[sharpn superadmin]')).toEqual(['sharpn', 'superadmin'])
  })
  it('JSON pole aj skutočné pole', () => {
    expect(parseGroups('["a","b"]')).toEqual(['a', 'b'])
    expect(parseGroups(['a'])).toEqual(['a'])
  })
  it('prázdne', () => {
    expect(parseGroups(undefined)).toEqual([])
    expect(parseGroups('[]')).toEqual([])
  })
})

describe('actionsOf', () => {
  it('superadmin všetko vrátane zákazníka naprieč produktmi', () => {
    expect(actionsOf(['superadmin'], 'sharpn')).toEqual(['read', 'write', 'export', 'customers'])
  })
  it('skupina produktu všetko v produkte, ale nie súhrn pre rozcestník', () => {
    expect(actionsOf(['sharpn'], 'sharpn')).toEqual(['read', 'write', 'export'])
  })
  it('support len čítanie', () => {
    expect(actionsOf(['sharpn-support'], 'sharpn')).toEqual(['read'])
  })
  it('skupina iného produktu nič', () => {
    expect(actionsOf(['orgasm'], 'sharpn')).toEqual([])
  })
})

describe('operatorFrom', () => {
  it('prečíta nároky z JWT autorizátora', () => {
    const e = { requestContext: { http: { method: 'GET' }, authorizer: { jwt: { claims: { sub: 's1', email: 'a@b.sk', 'cognito:groups': '[sharpn]' } } } }, rawPath: '/me' } as HttpEvent
    expect(operatorFrom(e)).toEqual({ sub: 's1', email: 'a@b.sk', groups: ['sharpn'] })
  })
  it('bez nárokov null', () => {
    expect(operatorFrom({ requestContext: { http: { method: 'GET' } }, rawPath: '/' } as HttpEvent)).toBeNull()
  })
})

describe('udalosť bez requestContext', () => {
  it('bez nárokov nie je operátor (401), nespadne', () => {
    expect(operatorFrom({})).toBeNull()
    expect(operatorFrom({ requestContext: {} })).toBeNull()
  })
})
