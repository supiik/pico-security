// Štruktúrované logy pre Lambdy všetkých aplikácií – jeden objekt ECS (Elastic Common Schema) na riadok, rovnaké polia ako orgasm,
// takže logy z viacerých aplikácií sa dajú hľadať spolu (CloudWatch Logs Insights cez viac skupín) alebo poslať do jedného zberača
// (Firehose → OpenSearch / Grafana / Datadog) a spojiť podľa trace.id alebo http.request.id.
//
// Kontext požiadavky je v module: Lambda spracúva v jednom prostredí vždy len jednu udalosť naraz, takže sa nemieša.
// Do kontextu patria len nepriehľadné id (zákazník, používateľ ako id); e-maily, mená, telá požiadaviek, query a tokeny nikdy –
// `maskPii` navyše nahradí každý e-mail, ktorý by sa do správy dostal. Bez závislostí (beží aj v prehliadači – mock).

export type LogLevel = 'DEBUG' | 'INFO' | 'WARN' | 'ERROR'
export type LogFields = Record<string, unknown>

export const Fields = {
  TRACE_ID: 'trace.id',
  SPAN_ID: 'span.id',
  REQUEST_ID: 'http.request.id',
  REQUEST_METHOD: 'http.request.method',
  URL_PATH: 'url.path',
  RESPONSE_STATUS: 'http.response.status_code',
  /** nanosekundy (ECS) */
  EVENT_DURATION: 'event.duration',
  TENANT_ID: 'tenant.id',
  USER_ID: 'user.id',
  USER_ROLES: 'user.roles',
  FAAS_COLDSTART: 'faas.coldstart',
} as const

export const EMAIL_PLACEHOLDER = '[redacted-email]'
const EMAIL = /[A-Za-z0-9!#$%&'*+/=?^_`{|}~.-]+@[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+/g
export const maskPii = (v: string) => (v.includes('@') ? v.replace(EMAIL, EMAIL_PLACEHOLDER) : v)

const LEVEL: Record<LogLevel, number> = { DEBUG: 10, INFO: 20, WARN: 30, ERROR: 40 }
const env = (k: string): string | undefined => (globalThis as { process?: { env: Record<string, string | undefined> } }).process?.env?.[k]

let service = env('LOG_SERVICE') ?? 'app'
let environment = env('APP_ENV')
let context: LogFields = {}
let coldStart = true

/** názov aplikácie (service.name – rovnaký pre všetky Lambdy aplikácie) a prostredie (main / test) */
export function configureLog(o: { service: string; env?: string }): void {
  service = o.service
  if (o.env !== undefined) environment = o.env
}
export function setLogContext(fields: LogFields): void { context = { ...fields } }
export function addLogContext(fields: LogFields): void { context = { ...context, ...fields } }
export function getLogContext(): LogFields { return { ...context } }

function nest(fields: LogFields): Record<string, unknown> {
  const out: Record<string, unknown> = {}
  for (const [path, raw] of Object.entries(fields)) {
    if (raw === undefined || raw === null) continue
    const value = typeof raw === 'bigint' ? raw.toString() : typeof raw === 'string' ? maskPii(raw) : raw
    const parts = path.split('.')
    let node = out
    for (const p of parts.slice(0, -1)) {
      const next = node[p]
      node = (typeof next === 'object' && next !== null ? next : (node[p] = {})) as Record<string, unknown>
    }
    node[parts[parts.length - 1]!] = value
  }
  return out
}
function errorFields(e: unknown): Record<string, unknown> {
  if (e instanceof Error) return { type: e.name, message: maskPii(e.message), ...(e.stack ? { stack_trace: maskPii(e.stack) } : {}) }
  return { type: typeof e, message: maskPii(String(e)) }
}

type Sink = (line: string) => void
const defaultSink: Sink = (line) => {
  const out = (globalThis as { process?: { stdout?: { write(s: string): void } } }).process?.stdout
  if (out) out.write(line + '\n') // nie console.log – Lambda pred neho pridáva vlastnú predponu
  else console.log(line)
}
let sink: Sink = defaultSink
/** pre testy */
export function setLogSink(next?: Sink): void { sink = next ?? defaultSink }

function emit(level: LogLevel, message: string, fields?: LogFields, error?: unknown): void {
  if (LEVEL[level] < (LEVEL[(env('LOG_LEVEL') ?? 'INFO').toUpperCase() as LogLevel] ?? LEVEL.INFO)) return
  sink(JSON.stringify({
    '@timestamp': new Date().toISOString(),
    log: { level, logger: service },
    message: maskPii(message),
    service: { name: service, environment },
    ...(env('AWS_LAMBDA_FUNCTION_NAME') ? { faas: { name: env('AWS_LAMBDA_FUNCTION_NAME') } } : {}),
    ...nest({ ...context, ...fields }),
    ...(error !== undefined ? { error: errorFields(error) } : {}),
    ecs: { version: '8.11' },
  }))
}

export const log = {
  debug: (message: string, fields?: LogFields) => emit('DEBUG', message, fields),
  info: (message: string, fields?: LogFields) => emit('INFO', message, fields),
  warn: (message: string, fields?: LogFields, error?: unknown) => emit('WARN', message, fields, error),
  error: (message: string, error?: unknown, fields?: LogFields) => emit('ERROR', message, fields, error),
}

// ---------- korelácia: trace.id a http.request.id ----------
const TRACEPARENT = /^[0-9a-f]{2}-([0-9a-f]{32})-[0-9a-f]{16}-[0-9a-f]{2}$/i
const XRAY_ROOT = /Root=1-([0-9a-f]{8})-([0-9a-f]{24})/i
/** X-Request-ID posiela volajúci – iný tvar sa nahradí, nedôveruje sa mu */
const SAFE_REQUEST_ID = /^[A-Za-z0-9._-]{1,64}$/
const hex = (bytes: number) => [...globalThis.crypto.getRandomValues(new Uint8Array(bytes))].map((b) => b.toString(16).padStart(2, '0')).join('')
const header = (h: Record<string, string | undefined> | undefined, name: string) => (h ? Object.entries(h).find(([k]) => k.toLowerCase() === name)?.[1] : undefined)

export function resolveTraceId(headers?: Record<string, string | undefined>): string {
  const tp = header(headers, 'traceparent')?.match(TRACEPARENT)
  if (tp) return tp[1]!.toLowerCase()
  const xr = (header(headers, 'x-amzn-trace-id') ?? env('_X_AMZN_TRACE_ID') ?? '').match(XRAY_ROOT)
  if (xr) return (xr[1]! + xr[2]!).toLowerCase()
  return hex(16)
}
export function resolveRequestId(headers?: Record<string, string | undefined>, awsRequestId?: string): string {
  const s = header(headers, 'x-request-id')
  if (s && SAFE_REQUEST_ID.test(s)) return s
  return awsRequestId ?? globalThis.crypto.randomUUID()
}

/** hlavičky pre volanie inej aplikácie (napr. admin → aquarium /intake): rovnaký trace.id a request id */
export function outboundTraceHeaders(): Record<string, string> {
  const trace = context[Fields.TRACE_ID]
  const req = context[Fields.REQUEST_ID]
  return {
    ...(typeof trace === 'string' ? { traceparent: `00-${trace}-${hex(8)}-01` } : {}),
    ...(typeof req === 'string' ? { 'x-request-id': req } : {}),
  }
}

interface HttpEventLike {
  rawPath?: string
  headers?: Record<string, string | undefined>
  requestContext?: { http?: { method?: string; path?: string } }
}
interface HttpResultLike { statusCode: number; headers?: Record<string, string | number | boolean> }

/**
 * Obal HTTP Lambdy (API Gateway HTTP API 2.0): nastaví kontext (trace, request id, metóda, cesta – bez query), na konci zapíše
 * riadok „HTTP request completed“ so stavom a trvaním a vráti `x-request-id` v odpovedi. Chyba sa zaloguje a pošle ďalej.
 */
export function withRequestLog<E extends HttpEventLike, R extends HttpResultLike, C extends { awsRequestId?: string } | undefined>(
  fn: (event: E, ctx: C) => Promise<R>,
): (event: E, ctx: C) => Promise<R> {
  return async (event, ctx) => {
    const started = Date.now()
    const requestId = resolveRequestId(event.headers, ctx?.awsRequestId)
    setLogContext({
      [Fields.TRACE_ID]: resolveTraceId(event.headers), [Fields.SPAN_ID]: hex(8), [Fields.REQUEST_ID]: requestId,
      [Fields.REQUEST_METHOD]: event.requestContext?.http?.method, [Fields.URL_PATH]: event.rawPath ?? event.requestContext?.http?.path,
    })
    const cold = coldStart
    coldStart = false
    try {
      const r = await fn(event, ctx)
      const status = r.statusCode
      const f = { [Fields.RESPONSE_STATUS]: status, [Fields.EVENT_DURATION]: (Date.now() - started) * 1e6, [Fields.FAAS_COLDSTART]: cold }
      if (status >= 500) log.error('HTTP request completed', undefined, f)
      else log.info('HTTP request completed', f)
      return { ...r, headers: { ...(r.headers ?? {}), 'x-request-id': requestId } }
    } catch (e) {
      log.error('HTTP request failed', e, { [Fields.EVENT_DURATION]: (Date.now() - started) * 1e6, [Fields.FAAS_COLDSTART]: cold })
      throw e
    }
  }
}

/** obal ne-HTTP Lambdy (pre-token, asynchrónne spustenie): kontext s id volania, chyba sa zaloguje a pošle ďalej */
export function withInvocationLog<E, R, C extends { awsRequestId?: string } | undefined>(name: string, fn: (event: E, ctx: C) => Promise<R>): (event: E, ctx: C) => Promise<R> {
  return async (event, ctx) => {
    const started = Date.now()
    setLogContext({ [Fields.TRACE_ID]: resolveTraceId(), [Fields.REQUEST_ID]: resolveRequestId(undefined, ctx?.awsRequestId), 'event.action': name })
    const cold = coldStart
    coldStart = false
    try {
      const r = await fn(event, ctx)
      log.debug('invocation completed', { [Fields.EVENT_DURATION]: (Date.now() - started) * 1e6, [Fields.FAAS_COLDSTART]: cold })
      return r
    } catch (e) {
      log.error('invocation failed', e, { [Fields.EVENT_DURATION]: (Date.now() - started) * 1e6, [Fields.FAAS_COLDSTART]: cold })
      throw e
    }
  }
}
