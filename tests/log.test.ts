import { afterEach, describe, expect, it } from 'vitest'
import { addLogContext, configureLog, log, maskPii, outboundTraceHeaders, resolveRequestId, resolveTraceId, setLogSink, withInvocationLog, withRequestLog } from '../src/log.ts'

const lines: Record<string, any>[] = []
setLogSink((l) => lines.push(JSON.parse(l)))
afterEach(() => { lines.length = 0 })

describe('log', () => {
  it('ECS riadok: služba, vnorené polia, maskovaný e-mail', () => {
    configureLog({ service: 'aquarium', env: 'test' })
    log.info('poslané na jan@firma.sk', { 'tenant.id': 'C-0001' })
    expect(lines[0]).toMatchObject({ message: 'poslané na [redacted-email]', service: { name: 'aquarium', environment: 'test' }, tenant: { id: 'C-0001' }, log: { level: 'INFO' }, ecs: { version: '8.11' } })
    expect(maskPii('a b@c.sk d')).toBe('a [redacted-email] d')
  })
  it('korelácia: traceparent, X-Ray, X-Request-ID len v bezpečnom tvare', () => {
    expect(resolveTraceId({ traceparent: '00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01' })).toBe('0af7651916cd43dd8448eb211c80319c')
    expect(resolveTraceId({ 'X-Amzn-Trace-Id': 'Root=1-5759e988-bd862e3fe1be46a994272793' })).toBe('5759e988bd862e3fe1be46a994272793')
    expect(resolveTraceId()).toMatch(/^[0-9a-f]{32}$/)
    expect(resolveRequestId({ 'X-Request-ID': 'abc-1' })).toBe('abc-1')
    expect(resolveRequestId({ 'x-request-id': 'zlé id s medzerou' }, 'aws-1')).toBe('aws-1')
  })
  it('obal HTTP: riadok o požiadavke, x-request-id v odpovedi, odchádzajúce hlavičky s tým istým trace', async () => {
    let out: Record<string, string> = {}
    const h = withRequestLog(async (_e: { rawPath: string; headers: Record<string, string>; requestContext: { http: { method: string } } }, _c: { awsRequestId: string }) => {
      addLogContext({ 'user.id': 'u1' })
      out = outboundTraceHeaders()
      return { statusCode: 201 }
    })
    const r = await h({ rawPath: '/crm/customers', headers: { traceparent: '00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01' }, requestContext: { http: { method: 'POST' } } }, { awsRequestId: 'r-1' })
    expect((r as { headers?: unknown }).headers).toEqual({ 'x-request-id': 'r-1' })
    expect(lines.at(-1)).toMatchObject({ message: 'HTTP request completed', http: { request: { id: 'r-1', method: 'POST' }, response: { status_code: 201 } }, url: { path: '/crm/customers' }, trace: { id: '0af7651916cd43dd8448eb211c80319c' }, user: { id: 'u1' } })
    expect(out['x-request-id']).toBe('r-1')
    expect(out.traceparent).toMatch(/^00-0af7651916cd43dd8448eb211c80319c-[0-9a-f]{16}-01$/)
  })
  it('chyba v obale sa zaloguje so stack trace a pošle ďalej', async () => {
    const h = withInvocationLog('pretoken', async () => { throw new Error('zle pre x@y.sk') })
    await expect(h({}, undefined)).rejects.toThrow()
    expect(lines.at(-1)).toMatchObject({ message: 'invocation failed', log: { level: 'ERROR' }, error: { type: 'Error', message: 'zle pre [redacted-email]' }, event: { action: 'pretoken' } })
  })
})
