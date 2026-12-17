/**
 * RFC 9457 Problem Details helpers for HTTP APIs (`application/problem+json`).
 */

export const PROBLEM_CONTENT_TYPE = 'application/problem+json; charset=utf-8'

export interface ProblemErrorItem {
  field?: string
  code: string
  message: string
}

export interface ProblemDetail {
  type: string
  title: string
  status: number
  detail?: string
  instance?: string
  traceId?: string
  errors?: ProblemErrorItem[]
}

export interface ProblemOptions {
  type?: string
  detail?: string
  instance?: string
  traceId?: string
  errors?: ProblemErrorItem[]
}

const DEFAULT_TITLES: Record<number, string> = {
  400: 'Bad Request',
  401: 'Unauthorized',
  402: 'Payment Required',
  403: 'Forbidden',
  404: 'Not Found',
  405: 'Method Not Allowed',
  409: 'Conflict',
  413: 'Payload Too Large',
  422: 'Unprocessable Content',
  429: 'Too Many Requests',
  500: 'Internal Server Error',
  502: 'Bad Gateway',
  503: 'Service Unavailable',
}

const PROBLEM_TYPE_BASE = 'https://api.pico-aquatic.sk/problems/'

function defaultType(status: number): string {
  switch (status) {
    case 400: return `${PROBLEM_TYPE_BASE}bad-request`
    case 401: return `${PROBLEM_TYPE_BASE}unauthorized`
    case 403: return `${PROBLEM_TYPE_BASE}forbidden`
    case 404: return `${PROBLEM_TYPE_BASE}not-found`
    case 405: return `${PROBLEM_TYPE_BASE}method-not-allowed`
    case 409: return `${PROBLEM_TYPE_BASE}conflict`
    case 422: return `${PROBLEM_TYPE_BASE}validation-error`
    case 429: return `${PROBLEM_TYPE_BASE}rate-limited`
    default: return status >= 500 ? `${PROBLEM_TYPE_BASE}internal-error` : 'about:blank'
  }
}

/**
 * Builds an RFC 9457 ProblemDetail payload.
 * Callers must sanitize `detail` so internal errors or PII are never leaked.
 */
export function problemDetail(status: number, detail: string, opts: ProblemOptions = {}): ProblemDetail {
  const title = DEFAULT_TITLES[status] ?? 'Error'
  return {
    type: opts.type ?? defaultType(status),
    title,
    status,
    detail: opts.detail ?? detail,
    ...(opts.instance ? { instance: opts.instance } : {}),
    ...(opts.traceId ? { traceId: opts.traceId } : {}),
    ...(opts.errors?.length ? { errors: opts.errors } : {}),
  }
}

/**
 * Builds an API Gateway HTTP API v2 compatible response with `application/problem+json`.
 */
export function problemHttpResult(status: number, detail: string, opts: ProblemOptions = {}) {
  return {
    statusCode: status,
    headers: { 'content-type': PROBLEM_CONTENT_TYPE, 'cache-control': 'no-store' },
    body: JSON.stringify(problemDetail(status, detail, opts)),
  }
}

/**
 * Extracts a W3C traceparent, AWS X-Ray, GCP Cloud Trace, or fallback requestId.
 */
export function extractTraceId(headers?: Record<string, string | undefined>, requestId?: string): string | undefined {
  if (headers) {
    for (const [k, v] of Object.entries(headers)) {
      if (!v) continue
      const key = k.toLowerCase()
      if (key === 'traceparent') {
        const parts = v.split('-')
        if (parts[1] && /^[0-9a-f]{32}$/i.test(parts[1]) && !/^0{32}$/.test(parts[1])) return parts[1].toLowerCase()
      }
      if (key === 'x-cloud-trace-context') {
        const id = v.split('/')[0]
        if (id && /^[0-9a-f]{32}$/i.test(id)) return id.toLowerCase()
      }
      if (key === 'x-amzn-trace-id') {
        const m = v.match(/Root=1-([0-9a-f]{8})-([0-9a-f]{24})/i)
        if (m) return `${m[1]}${m[2]}`.toLowerCase()
      }
    }
  }
  return requestId || undefined
}
