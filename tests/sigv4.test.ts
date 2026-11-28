import { describe, expect, it } from 'vitest'
import { credentialsFromEnv, signRequest } from '../src/sigv4.ts'

// testovací vektor AWS „get-vanilla“ (aws-sig-v4-test-suite)
const creds = { accessKeyId: 'AKIDEXAMPLE', secretAccessKey: 'wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY' }
const now = new Date('2015-08-30T12:36:00Z')

describe('sigv4', () => {
  it('get-vanilla', async () => {
    const h = await signRequest({ method: 'GET', url: 'https://example.amazonaws.com/' }, { region: 'us-east-1', service: 'service', credentials: creds, now })
    expect(h.authorization).toBe('AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31')
    expect(h['x-amz-date']).toBe('20150830T123600Z')
  })
  it('get-vanilla-query-order-key-case', async () => {
    const h = await signRequest({ method: 'GET', url: 'https://example.amazonaws.com/?Param2=value2&Param1=value1' }, { region: 'us-east-1', service: 'service', credentials: creds, now })
    expect(h.authorization).toContain('Signature=b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500')
  })
  it('session token je podpísaná hlavička', async () => {
    const h = await signRequest({ method: 'POST', url: 'https://x.execute-api.eu-central-1.amazonaws.com/intake', body: '{}', headers: { 'content-type': 'application/json' } },
      { region: 'eu-central-1', service: 'execute-api', credentials: { ...creds, sessionToken: 'tok' }, now })
    expect(h['x-amz-security-token']).toBe('tok')
    expect(h.authorization).toContain('SignedHeaders=content-type;host;x-amz-date;x-amz-security-token')
  })
  it('poverenia z prostredia', () => {
    expect(credentialsFromEnv({})).toBeNull()
    expect(credentialsFromEnv({ AWS_ACCESS_KEY_ID: 'a', AWS_SECRET_ACCESS_KEY: 'b', AWS_SESSION_TOKEN: 'c' })).toEqual({ accessKeyId: 'a', secretAccessKey: 'b', sessionToken: 'c' })
  })
})
