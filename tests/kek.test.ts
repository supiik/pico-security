import { describe, expect, it } from 'vitest'
import { itemDekStore, kekWrapper } from '../src/kek.ts'
import type { KekAws } from '../src/kek.ts'
import { makeVault } from '../src/crypto.ts'

function fakeAws() {
  const ssm = new Map<string, string>()
  const calls: string[] = []
  const aws: KekAws = {
    // „KMS“: XOR s kontextom stačí na test, že sa kontext posiela
    async kmsEncrypt(keyId, p, ctx) { calls.push(`enc:${ctx.app}:${ctx.subject}`); return { keyId, blob: p.map((b) => b ^ 7) } },
    async kmsDecrypt(_k, blob, ctx) { calls.push(`dec:${ctx.app}:${ctx.subject}`); return blob.map((b) => b ^ 7) },
    async ssmGet(n) { return ssm.get(n) },
    async ssmPutIfAbsent(n, v) { if (!ssm.has(n)) ssm.set(n, v) },
  }
  return { aws, ssm, calls }
}
function items() {
  const m = new Map<string, string>()
  return { m, store: itemDekStore({ get: async (pk, sk) => m.get(`${pk}|${sk}`), putIfAbsent: async (pk, sk, d) => (m.has(`${pk}|${sk}`) ? false : (m.set(`${pk}|${sk}`, d), true)) }) }
}

describe('kek', () => {
  it('test vetva: kľúč v SSM vznikne raz, dve aplikácie čítajú ten istý záznam', async () => {
    const { aws, ssm } = fakeAws()
    const { m, store } = items()
    const a = makeVault({ app: 'a', wrapper: kekWrapper('/aquarium/test/kek-root', aws), store })
    const sealed = await a.seal({ id: 1, name: 'Ján' }, ['name'], 'org#1', ['a', 'b'])
    expect(ssm.size).toBe(1)
    expect([...m.keys()]).toEqual(['dek#org#1|dek'])
    const b = makeVault({ app: 'b', wrapper: kekWrapper('/aquarium/test/kek-root', aws), store })
    expect(await b.open(sealed, 'org#1')).toEqual({ id: 1, name: 'Ján' })
  })
  it('main: KMS s kontextom {app, subject}', async () => {
    const { aws, calls } = fakeAws()
    const { store } = items()
    const v = makeVault({ app: 'a', wrapper: kekWrapper('arn:aws:kms:eu-central-1:1:key/x', aws), store })
    await v.encrypt('s1', ['a', 'b'], 'x')
    expect(calls).toEqual(['enc:a:s1', 'enc:b:s1'])
  })
  it('bez KEK chyba', () => {
    expect(() => kekWrapper('', fakeAws().aws)).toThrow('KEK')
  })
})
