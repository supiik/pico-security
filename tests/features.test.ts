import { describe, expect, it, vi } from 'vitest'
import { createFeatureClient, resolveRemoteConfigEnv } from '../src/features.ts'
import type { RemoteFlagLoader } from '../src/features.ts'

describe('resolveRemoteConfigEnv', () => {
  it('returns null in mock mode or when required Firebase variables are missing', () => {
    expect(resolveRemoteConfigEnv({
      VITE_MOCK: '1',
      VITE_IDENTITY_API_KEY: 'key-1',
      VITE_IDENTITY_PROJECT_ID: 'proj-1',
      VITE_FIREBASE_APP_ID: '1:123:web:abc',
    })).toBeNull()

    expect(resolveRemoteConfigEnv({
      VITE_IDENTITY_API_KEY: 'key-1',
      VITE_IDENTITY_PROJECT_ID: 'proj-1',
    })).toBeNull()
  })

  it('resolves trimmed Firebase Remote Config settings when complete', () => {
    expect(resolveRemoteConfigEnv({
      VITE_IDENTITY_API_KEY: ' key-1 ',
      VITE_IDENTITY_PROJECT_ID: ' proj-1 ',
      VITE_FIREBASE_APP_ID: ' 1:123:web:abc ',
      VITE_IDENTITY_AUTH_DOMAIN: ' app.example ',
    })).toEqual({
      apiKey: 'key-1',
      projectId: 'proj-1',
      appId: '1:123:web:abc',
      authDomain: 'app.example',
    })
  })
})

describe('createFeatureClient', () => {
  const defaults = { pilot_notices_preview: false, another_flag: true }

  it('keeps defaults and skips loader when env is incomplete', async () => {
    const loader = vi.fn()
    const onUpdate = vi.fn()
    const client = createFeatureClient(defaults, { env: {}, loader, onUpdate })

    expect(client.getFlags()).toEqual(defaults)
    expect(client.isEnabled('pilot_notices_preview')).toBe(false)
    expect(client.isEnabled('another_flag')).toBe(true)

    await client.init()
    expect(loader).not.toHaveBeenCalled()
    expect(onUpdate).not.toHaveBeenCalled()
  })

  it('updates flags and invokes onUpdate when remote loader succeeds', async () => {
    const loader = vi.fn<RemoteFlagLoader<typeof defaults>>(async () => ({ pilot_notices_preview: true }))
    const onUpdate = vi.fn()
    const client = createFeatureClient(defaults, {
      env: {
        VITE_IDENTITY_API_KEY: 'key-1',
        VITE_IDENTITY_PROJECT_ID: 'proj-1',
        VITE_FIREBASE_APP_ID: '1:123:web:abc',
      },
      loader,
      onUpdate,
    })

    await client.init()
    expect(loader).toHaveBeenCalledTimes(1)
    expect(client.isEnabled('pilot_notices_preview')).toBe(true)
    expect(client.isEnabled('another_flag')).toBe(true)
    expect(onUpdate).toHaveBeenCalledWith({ pilot_notices_preview: true, another_flag: true })

    await client.init()
    expect(loader).toHaveBeenCalledTimes(1)
  })

  it('falls back to defaults without throwing when remote loader rejects', async () => {
    const loader = vi.fn<RemoteFlagLoader<typeof defaults>>(async () => {
      throw new Error('network timeout')
    })
    const onUpdate = vi.fn()
    const client = createFeatureClient(defaults, {
      env: {
        VITE_IDENTITY_API_KEY: 'key-1',
        VITE_IDENTITY_PROJECT_ID: 'proj-1',
        VITE_FIREBASE_APP_ID: '1:123:web:abc',
      },
      loader,
      onUpdate,
    })

    await expect(client.init()).resolves.toBeUndefined()
    expect(client.getFlags()).toEqual(defaults)
    expect(onUpdate).not.toHaveBeenCalled()
  })
})
