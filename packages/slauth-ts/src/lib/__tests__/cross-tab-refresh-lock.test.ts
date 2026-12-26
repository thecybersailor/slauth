import { AuthApi } from '../../AuthApi'
import { MemoryStorage } from '../storage'
import MockAdapter from 'axios-mock-adapter'

class FakeNavigatorLocks {
  private locked = new Set<string>()
  private waiters = new Map<string, Array<() => void>>()

  async request<T>(name: string, callback: () => Promise<T>): Promise<T> {
    const waiting = this.waiters.get(name) ?? []
    this.waiters.set(name, waiting)
    if (this.locked.has(name)) await new Promise<void>(resolve => waiting.push(resolve))
    this.locked.add(name)
    try {
      return await callback()
    } finally {
      this.locked.delete(name)
      waiting.shift()?.()
    }
  }
}

describe('Cross-tab refresh coordination (navigator.locks)', () => {
  beforeEach(() => {
    Object.assign(globalThis, {
      window: new EventTarget(),
      document: new EventTarget(),
      navigator: { locks: new FakeNavigatorLocks() },
      BroadcastChannel: class {
        postMessage(value: unknown) { expect(value).toBeNull() }
        close() {}
      }
    })
  })

  afterEach(() => {
    for (const key of ['window', 'document', 'navigator', 'BroadcastChannel']) Reflect.deleteProperty(globalThis, key)
  })

  it('should handle high concurrency with slow refresh and reuse refreshed session', async () => {
    const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms))

    const storage = new MemoryStorage()
    const storageKey = 'test.auth.token'
    const baseURL = 'http://localhost:8080/auth'

    const session = {
      owner: 'a'.repeat(32),
      access_token: 'access-token-1',
      refresh_token: 'refresh-token-1',
      expires_at: Math.floor(Date.now() / 1000) + 3600,
      user: { id: '1', email: 'test@example.com' }
    }
    storage.setItem(storageKey, JSON.stringify(session))

    const authClientA = new AuthApi(baseURL, {
      storage,
      storageKey,
      autoRefreshToken: true,
      persistSession: true,
      debug: false
    })
    const authClientB = new AuthApi(baseURL, {
      storage,
      storageKey,
      autoRefreshToken: true,
      persistSession: true,
      debug: false
    })

    await new Promise((resolve) => setTimeout(resolve, 50))

    const axiosA = (authClientA as any).api.client
    const axiosB = (authClientB as any).api.client

    const mockA = new MockAdapter(axiosA)
    const mockB = new MockAdapter(axiosB)

    let aGetCalls = 0
    let bGetCalls = 0
    mockA.onGet('/user').reply(() => {
      aGetCalls++
      if (aGetCalls <= 5) {
        return [401, { error: { message: 'Token expired', key: 'auth.unauthorized', type: 'user' } }]
      }
      return [200, { data: { user: { id: '1' } } }]
    })
    mockB.onGet('/user').reply(() => {
      bGetCalls++
      if (bGetCalls <= 5) {
        return [401, { error: { message: 'Token expired', key: 'auth.unauthorized', type: 'user' } }]
      }
      return [200, { data: { user: { id: '1' } } }]
    })

    const refreshUrl = `${baseURL}/token?grant_type=refresh_token`
    mockA.onPost(refreshUrl).reply(async () => {
      await sleep(80) // simulate slow issuance / network delay
      return [
        200,
        {
          data: {
            session: {
              access_token: 'access-token-2',
              refresh_token: 'refresh-token-2',
              expires_at: Math.floor(Date.now() / 1000) + 3600,
              user: { id: '1', email: 'test@example.com' }
            }
          }
        }
      ]
    })
    mockB.onPost(refreshUrl).reply(200, {
      data: {
        session: {
          access_token: 'access-token-3',
          refresh_token: 'refresh-token-3',
          expires_at: Math.floor(Date.now() / 1000) + 3600,
          user: { id: '1', email: 'test@example.com' }
        }
      }
    })

    const requests = [
      ...Array.from({ length: 5 }, () => (authClientA as any).api.get('/user')),
      ...Array.from({ length: 5 }, () => (authClientB as any).api.get('/user'))
    ]

    const results = await Promise.all(requests)
    for (const r of results) {
      expect(r.error).toBeNull()
    }

    const isRefreshCall = (url: string | undefined) =>
      typeof url === 'string' && url.includes('/token?grant_type=refresh_token')

    const refreshCalls = mockA.history.post.filter((r) => isRefreshCall(r.url)).length +
      mockB.history.post.filter((r) => isRefreshCall(r.url)).length

    expect(refreshCalls).toBe(1)
    await expect(authClientA.getSession()).resolves.toMatchObject({ access_token: 'access-token-2' })
    await expect(authClientB.getSession()).resolves.toMatchObject({ access_token: 'access-token-2' })

    mockA.restore()
    mockB.restore()
  })

  it('should only perform one refresh across two AuthApi instances', async () => {
    const storage = new MemoryStorage()
    const storageKey = 'test.auth.token'
    const baseURL = 'http://localhost:8080/auth'

    const session = {
      owner: 'a'.repeat(32),
      access_token: 'access-token-1',
      refresh_token: 'refresh-token-1',
      expires_at: Math.floor(Date.now() / 1000) + 3600,
      user: { id: '1', email: 'test@example.com' }
    }
    storage.setItem(storageKey, JSON.stringify(session))

    const authClientA = new AuthApi(baseURL, {
      storage,
      storageKey,
      autoRefreshToken: true,
      persistSession: true,
      debug: false
    })
    const authClientB = new AuthApi(baseURL, {
      storage,
      storageKey,
      autoRefreshToken: true,
      persistSession: true,
      debug: false
    })

    // Wait for initializeSession() to load from storage
    await new Promise((resolve) => setTimeout(resolve, 50))

    const axiosA = (authClientA as any).api.client
    const axiosB = (authClientB as any).api.client

    const mockA = new MockAdapter(axiosA)
    const mockB = new MockAdapter(axiosB)

    mockA.onGet('/user').replyOnce(401, {
      error: { message: 'Token expired', key: 'auth.unauthorized', type: 'user' }
    })
    mockA.onGet('/user').reply(200, { data: { user: { id: '1' } } })

    mockB.onGet('/user').replyOnce(401, {
      error: { message: 'Token expired', key: 'auth.unauthorized', type: 'user' }
    })
    mockB.onGet('/user').reply(200, { data: { user: { id: '1' } } })

    const refreshUrl = `${baseURL}/token?grant_type=refresh_token`
    mockA.onPost(refreshUrl).reply(200, {
      data: {
        session: {
          access_token: 'access-token-2',
          refresh_token: 'refresh-token-2',
          expires_at: Math.floor(Date.now() / 1000) + 3600,
          user: { id: '1', email: 'test@example.com' }
        }
      }
    })
    mockB.onPost(refreshUrl).reply(200, {
      data: {
        session: {
          access_token: 'access-token-3',
          refresh_token: 'refresh-token-3',
          expires_at: Math.floor(Date.now() / 1000) + 3600,
          user: { id: '1', email: 'test@example.com' }
        }
      }
    })

    const [resA, resB] = await Promise.all([
      (authClientA as any).api.get('/user'),
      (authClientB as any).api.get('/user')
    ])

    expect(resA.error).toBeNull()
    expect(resB.error).toBeNull()

    const isRefreshCall = (url: string | undefined) =>
      typeof url === 'string' && url.includes('/token?grant_type=refresh_token')

    const refreshCalls = mockA.history.post.filter((r) => isRefreshCall(r.url)).length +
      mockB.history.post.filter((r) => isRefreshCall(r.url)).length

    expect(refreshCalls).toBe(1)

    mockA.restore()
    mockB.restore()
  })
})

describe('In-process refresh coordination outside the browser', () => {
  it('should still only perform one refresh across two AuthApi instances', async () => {
    const storage = new MemoryStorage()
    const storageKey = 'test.auth.token'
    const baseURL = 'http://localhost:8080/auth'

    const session = {
      owner: 'a'.repeat(32),
      access_token: 'access-token-1',
      refresh_token: 'refresh-token-1',
      expires_at: Math.floor(Date.now() / 1000) + 3600,
      user: { id: '1', email: 'test@example.com' }
    }
    storage.setItem(storageKey, JSON.stringify(session))

    const authClientA = new AuthApi(baseURL, {
      storage,
      storageKey,
      autoRefreshToken: true,
      persistSession: true,
      debug: false
    })
    const authClientB = new AuthApi(baseURL, {
      storage,
      storageKey,
      autoRefreshToken: true,
      persistSession: true,
      debug: false
    })

    await new Promise((resolve) => setTimeout(resolve, 50))

    const axiosA = (authClientA as any).api.client
    const axiosB = (authClientB as any).api.client

    const mockA = new MockAdapter(axiosA)
    const mockB = new MockAdapter(axiosB)

    mockA.onGet('/user').replyOnce(401, {
      error: { message: 'Token expired', key: 'auth.unauthorized', type: 'user' }
    })
    mockA.onGet('/user').reply(200, { data: { user: { id: '1' } } })

    mockB.onGet('/user').replyOnce(401, {
      error: { message: 'Token expired', key: 'auth.unauthorized', type: 'user' }
    })
    mockB.onGet('/user').reply(200, { data: { user: { id: '1' } } })

    const refreshUrl = `${baseURL}/token?grant_type=refresh_token`
    mockA.onPost(refreshUrl).reply(200, {
      data: {
        session: {
          access_token: 'access-token-2',
          refresh_token: 'refresh-token-2',
          expires_at: Math.floor(Date.now() / 1000) + 3600,
          user: { id: '1', email: 'test@example.com' }
        }
      }
    })
    mockB.onPost(refreshUrl).reply(200, {
      data: {
        session: {
          access_token: 'access-token-3',
          refresh_token: 'refresh-token-3',
          expires_at: Math.floor(Date.now() / 1000) + 3600,
          user: { id: '1', email: 'test@example.com' }
        }
      }
    })

    const [resA, resB] = await Promise.all([
      (authClientA as any).api.get('/user'),
      (authClientB as any).api.get('/user')
    ])

    expect(resA.error).toBeNull()
    expect(resB.error).toBeNull()

    const isRefreshCall = (url: string | undefined) =>
      typeof url === 'string' && url.includes('/token?grant_type=refresh_token')

    const refreshCalls = mockA.history.post.filter((r) => isRefreshCall(r.url)).length +
      mockB.history.post.filter((r) => isRefreshCall(r.url)).length

    expect(refreshCalls).toBe(1)

    mockA.restore()
    mockB.restore()
  })
})
