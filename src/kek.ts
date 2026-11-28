// KEK a úložisko DEK pre @supiik/pico-security/crypto v Lambde – spoločné pre všetky aplikácie (bez závislostí: volania AWS
// dodá aplikácia cez `KekAws`, napr. src/aws-kek.ts s @aws-sdk/client-kms a client-ssm).
//   KEK = hodnota SSM /aquarium/<vetva>/kek (premenná KEK v Lambde):
//     - ARN kľúča KMS (main): Encrypt/Decrypt so šifrovacím kontextom {app, subject}; IAM dovolí Decrypt len pre vlastný app
//     - názov parametra SSM (test, začína „/“): 256-bitový kľúč v SecureString; ak chýba, vytvorí ho (bez prepísania)
import { fromB64, localWrapper, toB64 } from './crypto.ts'
import type { DekRecord, DekStore, KeyWrapper } from './crypto.ts'

/** volania AWS, ktoré KEK potrebuje (aplikácia ich napojí na AWS SDK) */
export interface KekAws {
  kmsEncrypt(keyId: string, plaintext: Uint8Array, context: Record<string, string>): Promise<{ keyId: string; blob: Uint8Array }>
  kmsDecrypt(keyId: string, blob: Uint8Array, context: Record<string, string>): Promise<Uint8Array>
  /** SecureString s dešifrovaním; undefined = parameter neexistuje */
  ssmGet(name: string): Promise<string | undefined>
  /** vytvorí SecureString, ak neexistuje (súbežný zápis: vyhrá prvý, ostatní nič nemenia) */
  ssmPutIfAbsent(name: string, value: string, description: string): Promise<void>
}

export function kmsWrapper(keyArn: string, aws: Pick<KekAws, 'kmsEncrypt' | 'kmsDecrypt'>): KeyWrapper {
  return {
    async wrap(dek, ctx) {
      const r = await aws.kmsEncrypt(keyArn, dek, { app: ctx.app, subject: ctx.subject })
      return { kid: r.keyId || keyArn, w: toB64(r.blob) }
    },
    unwrap: (k, ctx) => aws.kmsDecrypt(k.kid, fromB64(k.w), { app: ctx.app, subject: ctx.subject }),
  }
}

/** kľúč z SSM SecureString (test vetva); pri prvom použití ho vytvorí */
export function ssmWrapper(name: string, aws: Pick<KekAws, 'ssmGet' | 'ssmPutIfAbsent'>): KeyWrapper {
  let inner: Promise<KeyWrapper> | null = null
  const load = async (): Promise<KeyWrapper> => {
    let v = await aws.ssmGet(name)
    if (!v) {
      await aws.ssmPutIfAbsent(name, toB64(globalThis.crypto.getRandomValues(new Uint8Array(32))), 'KEK test vetvy – šifrovanie osobných údajov v aplikáciách (nemazať)')
      v = await aws.ssmGet(name)
    }
    if (!v) throw new Error('KEK v SSM sa nepodarilo načítať')
    return localWrapper(fromB64(v), `ssm:${name}`)
  }
  const get = () => {
    if (!inner) {
      inner = load()
      inner.catch(() => { inner = null })
    }
    return inner
  }
  return {
    wrap: async (dek, ctx) => (await get()).wrap(dek, ctx),
    unwrap: async (k, ctx) => (await get()).unwrap(k, ctx),
  }
}

/** KEK podľa hodnoty z SSM /aquarium/<vetva>/kek */
export function kekWrapper(kek: string, aws: KekAws): KeyWrapper {
  if (kek.startsWith('arn:')) return kmsWrapper(kek, aws)
  if (kek.startsWith('/')) return ssmWrapper(kek, aws)
  throw new Error('Chýba nastavenie KEK')
}

/** položky tabuľky aplikácie (pk, sk, d = JSON) – aplikácia ich napojí na DynamoDB */
export interface DekItems {
  get(pk: string, sk: string): Promise<string | undefined>
  /** zápis s podmienkou „neexistuje“; false = už existuje */
  putIfAbsent(pk: string, sk: string, d: string): Promise<boolean>
}

/** kde leží DEK subjektu: predvolene `dek#<subjekt>` / `dek` */
export const defaultDekKey = (subject: string) => ({ pk: `dek#${subject}`, sk: 'dek' })

export function itemDekStore(items: DekItems, key: (subject: string) => { pk: string; sk: string } = defaultDekKey): DekStore {
  return {
    async get(subject) {
      const { pk, sk } = key(subject)
      const d = await items.get(pk, sk)
      return d ? (JSON.parse(d) as DekRecord) : undefined
    },
    async create(subject, rec) {
      const { pk, sk } = key(subject)
      return items.putIfAbsent(pk, sk, JSON.stringify(rec))
    },
  }
}
