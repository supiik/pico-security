import { describe, expect, it, vi } from 'vitest'
import { BIDX_SUBJECT, fromB64, localWrapper, makeVault, memoryDekStore, normEmail, normPhone, toB64 } from '../src/crypto.ts'
import type { KeyWrapper } from '../src/crypto.ts'

const root = () => globalThis.crypto.getRandomValues(new Uint8Array(32))

function setup(app = 'app', readers = ['app', 'admin']) {
  const wrapper = localWrapper(root())
  const store = memoryDekStore()
  return { wrapper, store, readers, vault: makeVault({ app, wrapper, store }) }
}

describe('base64url', () => {
  it('tam a späť', () => {
    const b = new Uint8Array([0, 1, 250, 251, 255, 62, 63])
    expect(fromB64(toB64(b))).toEqual(b)
    expect(toB64(b)).not.toMatch(/[+/=]/)
  })
})

describe('vault', () => {
  it('šifruje a dešifruje; text je naviazaný na subjekt', async () => {
    const { vault, readers } = setup()
    const s = await vault.encrypt('user#1', readers, { a: 'Jana', b: 1 })
    expect(s.startsWith('e1.')).toBe(true)
    expect(s).not.toContain('Jana')
    expect(await vault.decrypt('user#1', s)).toEqual({ a: 'Jana', b: 1 })
    await vault.dek('user#2', readers)
    await expect(vault.decrypt('user#2', s)).rejects.toThrow()
  })

  it('DEK je jeden na subjekt, zabalený pre každého čitateľa; druhá aplikácia ho rozbalí svojím kontextom', async () => {
    const { vault, store, wrapper, readers } = setup()
    const s = await vault.encrypt('user#1', readers, 'x')
    await vault.encrypt('user#1', readers, 'y')
    expect(store.data.size).toBe(1)
    expect(Object.keys(store.data.get('user#1')!.keys)).toEqual(['app', 'admin'])
    const admin = makeVault({ app: 'admin', wrapper, store })
    expect(await admin.decrypt('user#1', s)).toBe('x')
    // aplikácia, pre ktorú DEK nie je zabalený, ho nedostane
    const other = makeVault({ app: 'iny', wrapper, store })
    await expect(other.decrypt('user#1', s)).rejects.toThrow(/nemá prístup/)
  })

  it('cache: KEK sa volá raz na subjekt, po TTL znova', async () => {
    let t = 0
    const inner = localWrapper(root())
    const wrapper: KeyWrapper = { wrap: inner.wrap, unwrap: vi.fn(inner.unwrap) }
    const store = memoryDekStore()
    const writer = makeVault({ app: 'app', wrapper, store })
    const s = await writer.encrypt('u', ['app'], 1)
    const reader = makeVault({ app: 'app', wrapper, store, ttlMs: 1000, now: () => t })
    await reader.decrypt('u', s)
    await reader.decrypt('u', s)
    expect(wrapper.unwrap).toHaveBeenCalledTimes(1)
    t = 2000
    await reader.decrypt('u', s)
    expect(wrapper.unwrap).toHaveBeenCalledTimes(2)
  })

  it('cache má strop počtu subjektov', async () => {
    const inner = localWrapper(root())
    const wrapper: KeyWrapper = { wrap: inner.wrap, unwrap: vi.fn(inner.unwrap) }
    const store = memoryDekStore()
    const w = makeVault({ app: 'app', wrapper, store })
    const a = await w.encrypt('a', ['app'], 1)
    const b = await w.encrypt('b', ['app'], 2)
    const r = makeVault({ app: 'app', wrapper, store, maxEntries: 1 })
    await r.decrypt('a', a)
    await r.decrypt('b', b) // vyhodí „a“
    await r.decrypt('a', a)
    expect(wrapper.unwrap).toHaveBeenCalledTimes(3)
  })

  it('súbežné vytvorenie DEK: vyhrá prvý zápis, druhý použije jeho kľúč', async () => {
    const { wrapper, store } = setup()
    const v1 = makeVault({ app: 'app', wrapper, store })
    const v2 = makeVault({ app: 'app', wrapper, store })
    const [x, y] = await Promise.all([v1.encrypt('u', ['app'], 'x'), v2.encrypt('u', ['app'], 'y')])
    const v3 = makeVault({ app: 'app', wrapper, store })
    expect(await v3.decrypt('u', x)).toBe('x')
    expect(await v3.decrypt('u', y)).toBe('y')
  })

  it('seal/open: vybrané (aj vnorené) polia do pii, ostatné čitateľné', async () => {
    const { vault, readers } = setup()
    const order = { id: 'o1', status: 'new', ownerName: 'Jana', address: { street: 'Hlavná 1', city: 'Trenčín' }, vet: { name: 'Dr. K', clinic: 'Sihoť' } }
    const sealed = await vault.seal(order, ['ownerName', 'address', 'vet.name', 'chyba'], 'user#1', readers)
    expect(sealed).toEqual({ id: 'o1', status: 'new', vet: { clinic: 'Sihoť' }, pii: expect.stringMatching(/^e1\./) })
    expect(JSON.stringify(sealed)).not.toMatch(/Jana|Hlavná|Dr\. K/)
    expect(order.ownerName).toBe('Jana') // originál sa nemení
    expect(await vault.open(sealed, 'user#1')).toEqual(order)
  })

  it('open: starý nešifrovaný záznam prejde bez zmeny', async () => {
    const { vault } = setup()
    expect(await vault.open({ id: 1, name: 'x' }, 'u')).toEqual({ id: 1, name: 'x' })
  })

  it('crypto-shredding: bez DEK záznam stratí šifrované polia a dostane erased', async () => {
    const { vault, store, readers } = setup()
    const sealed = await vault.seal({ id: 'p', name: 'Jana' }, ['name'], 'user#9', readers)
    store.data.delete('user#9')
    vault.forget('user#9')
    expect(await vault.open(sealed, 'user#9')).toEqual({ id: 'p', erased: true })
  })

  it('dešifrovanie bez DEK nevytvorí nový kľúč', async () => {
    const { vault, store } = setup()
    await expect(vault.decrypt('nikto', 'e1.AAAA')).rejects.toThrow(/neexistuje/)
    expect(store.data.size).toBe(0)
  })

  it('blind index: deterministický, iný pre iné pole, rovnaký v druhej aplikácii, bez hodnoty', async () => {
    const wrapper = localWrapper(root())
    const store = memoryDekStore()
    const app = makeVault({ app: 'app', wrapper, store, bidxReaders: ['admin'] })
    const admin = makeVault({ app: 'admin', wrapper, store })
    const a = await app.blindIndex('vetEmail', normEmail('  Kovac@Vet.SK '))
    expect(a).toBe(await app.blindIndex('vetEmail', 'kovac@vet.sk'))
    expect(a).not.toBe(await app.blindIndex('ownerEmail', 'kovac@vet.sk'))
    expect(a).not.toBe(await app.blindIndex('vetEmail', 'kovac@vet.cz'))
    expect(await admin.blindIndex('vetEmail', 'kovac@vet.sk')).toBe(a)
    expect(fromB64(a).length).toBe(16)
    expect(Object.keys(store.data.get(BIDX_SUBJECT)!.keys)).toEqual(['app', 'admin'])
  })

  it('čitatelia musia obsahovať vlastnú aplikáciu', async () => {
    const { vault } = setup()
    await expect(vault.encrypt('u', ['admin'], 1)).rejects.toThrow(/musia obsahovať/)
  })
})

describe('localWrapper', () => {
  it('kontext je súčasť zabalenia (iná aplikácia ani subjekt nerozbalí)', async () => {
    const w = localWrapper(root(), 'k1')
    const dek = root()
    const k = await w.wrap(dek, { app: 'a', subject: 's' })
    expect(await w.unwrap(k, { app: 'a', subject: 's' })).toEqual(dek)
    await expect(w.unwrap(k, { app: 'b', subject: 's' })).rejects.toThrow()
    await expect(w.unwrap(k, { app: 'a', subject: 't' })).rejects.toThrow()
    await expect(w.unwrap({ ...k, kid: 'k2' }, { app: 'a', subject: 's' })).rejects.toThrow(/neznámy/)
  })
  it('kľúč musí mať 32 bajtov', () => {
    expect(() => localWrapper(new Uint8Array(16))).toThrow()
  })
})

describe('normalizácia', () => {
  it('e-mail a telefón', () => {
    expect(normEmail(' A@B.sk ')).toBe('a@b.sk')
    expect(normPhone('00421 905 123-456')).toBe('+421905123456')
    expect(normPhone('+421 (905) 123 456')).toBe('+421905123456')
  })
})
