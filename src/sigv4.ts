// Podpis požiadavky AWS Signature V4 (WebCrypto, bez závislostí): admin aplikácia volá API aquaria chránené IAM
// (POST /intake) s povereniami svojej Lambdy. Poverenia sa nikde neukladajú ani nelogujú.

export interface AwsCredentials {
  accessKeyId: string
  secretAccessKey: string
  sessionToken?: string
}

/** poverenia z premenných prostredia Lambdy (AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, AWS_SESSION_TOKEN) */
export function credentialsFromEnv(env: Record<string, string | undefined> = (globalThis as { process?: { env: Record<string, string | undefined> } }).process?.env ?? {}): AwsCredentials | null {
  const accessKeyId = env.AWS_ACCESS_KEY_ID
  const secretAccessKey = env.AWS_SECRET_ACCESS_KEY
  if (!accessKeyId || !secretAccessKey) return null
  return { accessKeyId, secretAccessKey, ...(env.AWS_SESSION_TOKEN ? { sessionToken: env.AWS_SESSION_TOKEN } : {}) }
}

const enc = new TextEncoder()
const hex = (b: ArrayBuffer) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, '0')).join('')
const sha256 = async (s: string) => hex(await crypto.subtle.digest('SHA-256', enc.encode(s)))
async function hmac(key: ArrayBuffer | Uint8Array, s: string): Promise<ArrayBuffer> {
  const k = await crypto.subtle.importKey('raw', key as BufferSource, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'])
  return crypto.subtle.sign('HMAC', k, enc.encode(s))
}
/** RFC 3986 (AWS kóduje aj !'()*) */
const uri = (s: string) => encodeURIComponent(s).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`)

export interface SignInput {
  method: string
  url: string
  body?: string
  headers?: Record<string, string>
}
export interface SignOptions {
  region: string
  service: string
  credentials: AwsCredentials
  now?: Date
}

/** hlavičky na odoslanie (vrátane authorization a x-amz-date) */
export async function signRequest(req: SignInput, o: SignOptions): Promise<Record<string, string>> {
  const u = new URL(req.url)
  const amzDate = (o.now ?? new Date()).toISOString().replace(/[-:]/g, '').replace(/\.\d{3}/, '')
  const day = amzDate.slice(0, 8)
  const headers: Record<string, string> = {}
  for (const [k, v] of Object.entries(req.headers ?? {})) headers[k.toLowerCase()] = v.trim().replace(/\s+/g, ' ')
  headers.host = u.host
  headers['x-amz-date'] = amzDate
  if (o.credentials.sessionToken) headers['x-amz-security-token'] = o.credentials.sessionToken
  const names = Object.keys(headers).sort()
  const signed = names.join(';')
  const path = u.pathname.split('/').map((seg) => uri(decodeURIComponent(seg))).join('/') || '/'
  const query = [...u.searchParams].map(([k, v]) => [uri(k), uri(v)]).sort(([a, x], [b, y]) => (a === b ? (x < y ? -1 : 1) : a < b ? -1 : 1))
    .map(([k, v]) => `${k}=${v}`).join('&')
  const canonical = [req.method.toUpperCase(), path, query, names.map((n) => `${n}:${headers[n]}\n`).join(''), signed, await sha256(req.body ?? '')].join('\n')
  const scope = `${day}/${o.region}/${o.service}/aws4_request`
  const toSign = ['AWS4-HMAC-SHA256', amzDate, scope, await sha256(canonical)].join('\n')
  let key = await hmac(enc.encode(`AWS4${o.credentials.secretAccessKey}`), day)
  key = await hmac(key, o.region)
  key = await hmac(key, o.service)
  key = await hmac(key, 'aws4_request')
  const signature = hex(await hmac(key, toSign))
  const { host: _h, ...out } = headers
  return { ...out, authorization: `AWS4-HMAC-SHA256 Credential=${o.credentials.accessKeyId}/${scope}, SignedHeaders=${signed}, Signature=${signature}` }
}

/** fetch podpísaný SigV4 (napr. API Gateway s IAM autorizátorom: service = execute-api) */
export async function signedFetch(url: string, init: { method: string; body?: string; headers?: Record<string, string> }, o: SignOptions): Promise<Response> {
  const headers = await signRequest({ method: init.method, url, body: init.body, headers: init.headers }, o)
  return fetch(url, { method: init.method, body: init.body, headers })
}
