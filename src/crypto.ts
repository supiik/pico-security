// Šifrovanie osobných údajov v aplikáciách (obálka KEK → DEK) a blind indexy na vyhľadávanie. Bez závislostí:
// len Web Crypto (`globalThis.crypto`), beží v Lambde (Node 22) aj v prehliadači (mock).
//
// - KEK (key encryption key) nikdy nevidíme – balí a rozbaľuje ho `KeyWrapper` aplikácie (KMS so šifrovacím kontextom
//   {app, subject}; v test vetve kľúč z SSM; v mocku a testoch `localWrapper`).
// - DEK (data encryption key, AES-256-GCM) je jeden na subjekt (osoba, skupina záznamov). Ukladá sa zabalený pre každú
//   aplikáciu, ktorá ho smie čítať (`DekRecord.keys[app]`). Zmazanie DEK = údaje subjektu sa nedajú prečítať nikde,
//   ani v zálohách (crypto-shredding).
// - Rozbalené DEK držíme v pamäti (TTL, najviac `maxEntries` subjektov) – KMS sa volá len pri prvom prístupe.
// - Šifrovaný text je naviazaný na subjekt (AAD), takže sa nedá presunúť k inému subjektu.
// - Blind index = HMAC-SHA256 normalizovanej hodnoty skrátený na 16 B; kľúč pre každé pole sa odvodí (HKDF) zo spoločného
//   kľúča subjektu `BIDX_SUBJECT`. Len presná zhoda.

const subtle = globalThis.crypto.subtle
const enc = new TextEncoder()
const dec = new TextDecoder()

/** DEK zabalený jedným KEK (kid = identifikátor kľúča/verzie, w = zabalené bajty v base64url) */
export interface WrappedKey { kid: string; w: string }
/** šifrovací kontext pri balení DEK – KMS ho viaže na zabalený kľúč a IAM podľa `app` obmedzí Decrypt */
export interface KeyContext { app: string; subject: string }
export interface KeyWrapper {
  wrap(dek: Uint8Array, ctx: KeyContext): Promise<WrappedKey>
  unwrap(key: WrappedKey, ctx: KeyContext): Promise<Uint8Array>
}
/** záznam s DEK subjektu v tabuľke aplikácie */
export interface DekRecord { v: 1; keys: Record<string, WrappedKey>; createdAt: string }
export interface DekStore {
  get(subject: string): Promise<DekRecord | undefined>
  /** zapíše, len ak ešte neexistuje (podmienený zápis); false = niekto ho medzitým vytvoril */
  create(subject: string, rec: DekRecord): Promise<boolean>
}

/** subjekt so spoločným kľúčom blind indexov */
export const BIDX_SUBJECT = '_bidx'
const PREFIX = 'e1.'

// ---- base64url bez Buffer (prehliadač aj Node) ----
export function toB64(bytes: Uint8Array): string {
  let s = ''
  for (const b of bytes) s += String.fromCharCode(b)
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}
export function fromB64(s: string): Uint8Array {
  const b = atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4))
  const out = new Uint8Array(b.length)
  for (let i = 0; i < b.length; i++) out[i] = b.charCodeAt(i)
  return out
}
const random = (n: number) => globalThis.crypto.getRandomValues(new Uint8Array(n))
const buf = (u: Uint8Array) => u as Uint8Array<ArrayBuffer>

async function aesEncrypt(key: CryptoKey, plain: Uint8Array, aad: Uint8Array): Promise<Uint8Array> {
  const iv = random(12)
  const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: buf(aad) }, key, buf(plain)))
  const out = new Uint8Array(iv.length + ct.length)
  out.set(iv)
  out.set(ct, iv.length)
  return out
}
async function aesDecrypt(key: CryptoKey, data: Uint8Array, aad: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: buf(data.slice(0, 12)), additionalData: buf(aad) }, key, buf(data.slice(12))))
}
const importAes = (raw: Uint8Array) => subtle.importKey('raw', buf(raw), 'AES-GCM', false, ['encrypt', 'decrypt'])

/**
 * KEK ako vlastný 256-bitový kľúč (test vetva: SecureString v SSM; mock a testy: náhodný). Kontext {app, subject} je AAD –
 * oddeľuje aplikácie len kryptograficky, nie oprávneniami (to vie len KMS + IAM).
 */
export function localWrapper(root: Uint8Array, kid = 'local'): KeyWrapper {
  if (root.length !== 32) throw new Error('localWrapper: kľúč musí mať 32 bajtov')
  const key = importAes(root)
  const aad = (c: KeyContext) => enc.encode(`${c.app}|${c.subject}`)
  return {
    async wrap(dek, ctx) { return { kid, w: toB64(await aesEncrypt(await key, dek, aad(ctx))) } },
    async unwrap(k, ctx) {
      if (k.kid !== kid) throw new Error(`localWrapper: neznámy kľúč ${k.kid}`)
      return aesDecrypt(await key, fromB64(k.w), aad(ctx))
    },
  }
}

/** DEK v pamäti (mock, testy) */
export function memoryDekStore(): DekStore & { data: Map<string, DekRecord> } {
  const data = new Map<string, DekRecord>()
  return {
    data,
    async get(s) { return data.get(s) },
    async create(s, rec) {
      if (data.has(s)) return false
      data.set(s, rec)
      return true
    },
  }
}

export interface VaultOptions {
  /** aplikácia, ktorá kľúče používa (kontext pri rozbaľovaní) */
  app: string
  wrapper: KeyWrapper
  store: DekStore
  /** ako dlho držať rozbalený DEK v pamäti (predvolené 5 min) */
  ttlMs?: number
  /** najviac subjektov v pamäti (predvolené 1000) */
  maxEntries?: number
  now?: () => number
  /** ďalšie aplikácie, ktoré používajú tie isté blind indexy (pri vytvorení spoločného kľúča) */
  bidxReaders?: string[]
}

interface Cached { raw: Uint8Array; aes: Promise<CryptoKey>; until: number }

/** súčasť záznamu, ktorej DEK už neexistuje (zmazaný účet) */
export class ShreddedError extends Error {
  constructor(subject: string) { super(`Kľúč subjektu ${subject} neexistuje`) }
}

export function makeVault(opts: VaultOptions) {
  const ttl = opts.ttlMs ?? 5 * 60_000
  const max = opts.maxEntries ?? 1000
  const now = opts.now ?? Date.now
  const cache = new Map<string, Cached>()
  const hmacKeys = new Map<string, Promise<CryptoKey>>()
  let bidxRoot: Promise<CryptoKey> | null = null

  function remember(subject: string, raw: Uint8Array): Cached {
    cache.delete(subject)
    if (cache.size >= max) cache.delete(cache.keys().next().value!)
    const c = { raw, aes: importAes(raw), until: now() + ttl }
    cache.set(subject, c)
    return c
  }

  async function unwrapRecord(subject: string, rec: DekRecord): Promise<Uint8Array> {
    const k = rec.keys[opts.app]
    if (!k) throw new Error(`Aplikácia ${opts.app} nemá prístup ku kľúču subjektu ${subject}`)
    return opts.wrapper.unwrap(k, { app: opts.app, subject })
  }

  /** DEK subjektu; ak neexistuje a sú zadaní čitatelia, vytvorí ho (zabalený pre každého z nich) */
  async function dek(subject: string, readers?: string[]): Promise<Cached> {
    const hit = cache.get(subject)
    if (hit && hit.until > now()) {
      // posledne použitý na koniec (vyhadzuje sa najstarší)
      cache.delete(subject)
      cache.set(subject, hit)
      return hit
    }
    let rec = await opts.store.get(subject)
    if (!rec) {
      if (!readers) throw new ShreddedError(subject)
      if (!readers.includes(opts.app)) throw new Error(`Čitatelia kľúča musia obsahovať ${opts.app}`)
      const raw = random(32)
      const keys: Record<string, WrappedKey> = {}
      for (const app of readers) keys[app] = await opts.wrapper.wrap(raw, { app, subject })
      if (await opts.store.create(subject, { v: 1, keys, createdAt: new Date(now()).toISOString() })) return remember(subject, raw)
      rec = await opts.store.get(subject)
      if (!rec) throw new Error(`Kľúč subjektu ${subject} sa nepodarilo vytvoriť`)
    }
    return remember(subject, await unwrapRecord(subject, rec))
  }

  async function encrypt(subject: string, readers: string[], value: unknown): Promise<string> {
    const k = await dek(subject, readers)
    return PREFIX + toB64(await aesEncrypt(await k.aes, enc.encode(JSON.stringify(value)), enc.encode(subject)))
  }
  async function decrypt<T = unknown>(subject: string, sealed: string): Promise<T> {
    if (!sealed.startsWith(PREFIX)) throw new Error('Neznámy formát šifrovaného textu')
    const k = await dek(subject)
    return JSON.parse(dec.decode(await aesDecrypt(await k.aes, fromB64(sealed.slice(PREFIX.length)), enc.encode(subject)))) as T
  }

  /**
   * Zašifruje vybrané polia záznamu (aj vnorené, „vet.name“) do jedného poľa `pii`. Ostatné polia ostanú čitateľné
   * (indexy, stavy, časy). Chýbajúce polia sa preskočia.
   */
  async function seal<T extends object>(obj: T, fields: readonly string[], subject: string, readers: string[]): Promise<Sealed<T>> {
    const copy = structuredClone(obj) as Record<string, unknown>
    const pii: Record<string, unknown> = {}
    for (const f of fields) {
      const v = take(copy, f)
      if (v !== undefined) pii[f] = v
    }
    return { ...copy, pii: await encrypt(subject, readers, pii) } as Sealed<T>
  }
  /** opak `seal`; ak DEK subjektu už neexistuje, vráti záznam bez šifrovaných polí a s `erased: true` */
  async function open<T extends object>(obj: Sealed<T> | T, subject: string): Promise<T & { erased?: true }> {
    const { pii, ...rest } = obj as Record<string, unknown>
    if (typeof pii !== 'string') return obj as T // starý (nešifrovaný) záznam
    let data: Record<string, unknown>
    try {
      data = await decrypt<Record<string, unknown>>(subject, pii)
    } catch (e) {
      if (e instanceof ShreddedError) return { ...rest, erased: true } as T & { erased: true }
      throw e
    }
    for (const [f, v] of Object.entries(data)) put(rest, f, v)
    return rest as T
  }

  /** blind index hodnoty poľa (hodnotu normalizuj pred volaním – normEmail, normPhone) */
  async function blindIndex(field: string, value: string): Promise<string> {
    if (!bidxRoot) {
      bidxRoot = dek(BIDX_SUBJECT, [opts.app, ...(opts.bidxReaders ?? [])])
        .then((k) => subtle.importKey('raw', buf(k.raw), 'HKDF', false, ['deriveKey']))
      bidxRoot.catch(() => { bidxRoot = null })
    }
    let key = hmacKeys.get(field)
    if (!key) {
      const root = await bidxRoot
      key = subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: enc.encode(`bidx:${field}`) },
        root, { name: 'HMAC', hash: 'SHA-256', length: 256 }, false, ['sign'])
      hmacKeys.set(field, key)
    }
    const mac = new Uint8Array(await subtle.sign('HMAC', await key, enc.encode(value)))
    return toB64(mac.slice(0, 16))
  }

  /** zabudnúť DEK v pamäti (po zmazaní subjektu) */
  const forget = (subject: string) => { cache.delete(subject) }

  /** zabezpečí DEK subjektu (napr. vopred pri zakladaní) */
  const ensure = async (s: string, readers?: string[]): Promise<void> => { await dek(s, readers) }

  return { dek: ensure, encrypt, decrypt, seal, open, blindIndex, forget }
}

export type Vault = ReturnType<typeof makeVault>
/** záznam so šifrovanými poliami: `pii` = šifrovaný text */
export type Sealed<T> = Partial<T> & { pii: string }

function take(o: Record<string, unknown>, path: string): unknown {
  const parts = path.split('.')
  let cur: Record<string, unknown> | undefined = o
  for (const p of parts.slice(0, -1)) {
    const next: unknown = cur?.[p]
    cur = next && typeof next === 'object' ? (next as Record<string, unknown>) : undefined
  }
  const last = parts[parts.length - 1]
  if (!cur || !(last in cur)) return undefined
  const v = cur[last]
  delete cur[last]
  return v
}
function put(o: Record<string, unknown>, path: string, v: unknown) {
  const parts = path.split('.')
  let cur = o
  for (const p of parts.slice(0, -1)) {
    if (!cur[p] || typeof cur[p] !== 'object') cur[p] = {}
    cur = cur[p] as Record<string, unknown>
  }
  cur[parts[parts.length - 1]] = v
}

/** e-mail na porovnanie: bez medzier, malými písmenami */
export const normEmail = (s: string) => s.trim().toLowerCase()
/** telefón na porovnanie: len číslice a „+“, predpona 00 → + */
export const normPhone = (s: string) => s.replace(/[^\d+]/g, '').replace(/^00/, '+')
