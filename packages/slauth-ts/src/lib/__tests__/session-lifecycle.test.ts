import MockAdapter from 'axios-mock-adapter'
import { createClients, MemoryStorage } from '../../index'

const storageKey = 'probe'
const auth = { url: 'https://example.org/auth' }
const session = (id = 'alice', token = '0') => ({
  access_token: 'A' + token, refresh_token: 'R' + token,
  expires_at: Math.floor(Date.now() / 1000) + 3600, user: { id }
})
const refreshed = { data: { session: session('alice', '1') } }

function fixture(storage = new MemoryStorage()) {
  const { sessionManager: manager, authClient } = createClients({ auth, storageKey, storage })
  const mock = new MockAdapter((authClient as any).api.client)
  return { manager, api: authClient!, mock, storage }
}

test('default 401 handling and explicit refresh share one rotation', async () => {
  const { manager, api, mock } = fixture()
  await manager.setSession(session())
  mock.onGet('/user').replyOnce(401, {}).onGet('/user').reply(200, { data: { user: { id: 'alice' } } })
  mock.onPost().reply(200, refreshed)
  await api.getUser()
  expect(mock.history.get[1].headers?.Authorization).toEqual('Bearer A1')
  mock.resetHistory()
  await Promise.all([manager.refreshSession(), api.refreshSession(), api.refreshSession()])
  expect(mock.history.post).toHaveLength(1)
})

test.each([503, 'offline'])('initialization after %s retains credentials and retries', async status => {
  const storage = new MemoryStorage()
  storage.setItem(storageKey, JSON.stringify({ ...session(), owner: 'a'.repeat(32), expires_at: 1 }))
  const { api, mock } = fixture(storage)
  if (typeof status === 'number') mock.onPost().replyOnce(status, {})
  else mock.onPost().networkErrorOnce()
  mock.onPost().reply(200, refreshed)
  await expect(api.getSession()).rejects.toThrow(/Refresh failed|Cannot reach/)
  expect(JSON.parse(storage.getItem(storageKey)!).refresh_token).toBe('R0')
  expect((await api.getSession())?.access_token).toBe('A1')
})

test('permanently invalid credentials are dropped on restore', async () => {
  const storage = new MemoryStorage()
  storage.setItem(storageKey, JSON.stringify({ ...session(), owner: 'a'.repeat(32), expires_at: 1 }))
  const { api, mock } = fixture(storage)
  mock.onPost().reply(401, {})
  expect(await api.getSession()).toBeNull()
  expect(storage.getItem(storageKey)).toBeNull()
})

test.each(['logout', 'replace', 'same user'])('late rotation after %s cannot overwrite storage', async action => {
  const a = fixture()
  await a.manager.setSession(session())
  const b = fixture(a.storage)
  await b.api.getSession()
  let release!: () => void
  const pending = new Promise<void>(resolve => { release = resolve })
  let enter!: () => void
  const entered = new Promise<void>(resolve => { enter = resolve })
  a.mock.onPost().reply(async () => {
    enter()
    await pending
    return [200, refreshed]
  })
  const work = a.api.refreshSession()
  await entered
  if (action === 'logout') await b.manager.clearSession()
  else await b.manager.setSession(session(action === 'replace' ? 'bob' : 'alice', 'B'))
  release()
  await expect(work).rejects.toBeDefined()
  expect(await a.api.getSession()).toBeNull()
  expect(JSON.parse(a.storage.getItem(storageKey) ?? 'null')?.access_token).toBe(action === 'logout' ? undefined : 'AB')
})

test.each(['get', 'fetch'] as const)('late %s 401 never retries as another account', async method => {
  const { authClient: api, sessionManager: manager } = createClients({ auth, autoRefreshToken: true })
  if (!api) throw new Error('Expected auth client')
  await manager.setSession(session())
  const mock = new MockAdapter((api.request as any).client)
  mock.onGet().reply(async () => {
    await manager.setSession(session('bob', 'B'))
    return [401, {}]
  })
  const refresh = new MockAdapter((api as any).api.client)
  refresh.onPost().reply(200, refreshed)
  await api.request[method]('/account').catch(() => {})
  expect(refresh.history.post).toHaveLength(0)
  expect(mock.history.get).toHaveLength(1)
})

test('defaults isolate servers and scope shared persistence to the auth service', async () => {
  const first = createClients({ auth })
  await first.sessionManager.setSession(session())
  expect(await createClients({ auth }).sessionManager.getSession()).toBeNull()
  const storage = new MemoryStorage()
  const saved = session()
  await createClients({ auth, storage }).sessionManager.setSession(saved)
  expect(await createClients({ auth: {url: auth.url + '2'}, storage }).sessionManager.getSession()).toBeNull()
  expect(await createClients({ auth, storage }).sessionManager.getSession()).toEqual(saved)
})

test('a protocol can checkpoint a rotation without persisting the in-memory session', async () => {
  const { SessionManager } = await import('../../index')
  const storage = new MemoryStorage()
  type Credential = { id: string, requestId?: string }
  const make = () => new SessionManager<Credential, string>({
    storage, storageKey,
    protocol: {
      decode: value => value as Credential,
      subject: value => value.id,
      changed: () => new Error('changed'),
      classify: () => 'transient',
      async revoke() {},
      async restore(credential) { return { credential, session: credential.requestId! } },
      async renew(credential, context) {
        await context.persist({ ...credential, requestId: 'checkpoint' })
        await context.checkOwner()
        throw new Error('offline')
      }
    }
  })
  const manager = make()
  await manager.install({ credential: { id: 'alice' }, session: 'private' }, manager.generation)
  await expect(manager.current(() => true)).rejects.toThrow('offline')
  expect(storage.getItem(storageKey)).not.toContain('private')
  expect(await make().restore()).toBe('checkpoint')
})

test('a missing owner cannot be trusted', async () => {
  const storage = new MemoryStorage()
  storage.setItem(storageKey, JSON.stringify(session()))
  const { api } = fixture(storage)
  expect(await api.getSession()).toBeNull()
  expect(storage.getItem(storageKey)).toBeNull()
})

test('native token consumers follow a completed rotation from a second client', async () => {
  const a = fixture()
  await a.manager.setSession(session())
  const b = fixture(a.storage)
  await b.manager.getSession()
  b.mock.onPost().reply(200, refreshed)
  await b.api.refreshSession()
  expect(await a.manager.getAccessToken()).toBe('A1')
  expect(a.manager.getSnapshot()?.access_token).toBe('A1')
  expect(a.mock.history.post).toHaveLength(0)
})

test.each(['get', 'fetch', 'getUser'] as const)('a transient refresh failure during %s does not signal logout', async method => {
  const onUnauthorized = jest.fn()
  const { authClient: api, sessionManager: manager } = createClients({ auth, onUnauthorized })
  await manager.setSession(session())
  const client = (api as any).api
  const refresh = new MockAdapter(client.client)
  const request = method === 'getUser' ? refresh : new MockAdapter((api!.request as any).client)
  request.onGet().reply(401, {})
  refresh.onPost().reply(503, {})
  await expect(method === 'getUser' ? api!.getUser() : api!.request[method]('/profile')).rejects.toThrow('Refresh failed')
  expect(onUnauthorized).not.toHaveBeenCalled()
  expect(await manager.getAccessToken()).toBe('A0')
})

test('a stale manager cannot reset a replacement after observing a lost owner', async () => {
  const a = fixture()
  await a.manager.setSession(session())
  const b = fixture(a.storage)
  await b.api.getSession()
  await b.manager.setSession(session('bob', 'B'))
  expect(await a.api.getSession()).toBeNull()
  await a.manager.reset()
  expect(await b.manager.getAccessToken()).toBe('AB')
})

test('a failed login write revokes the new credential exactly once', async () => {
  const storage = new MemoryStorage()
  const { manager, mock } = fixture(storage)
  storage.setItem = () => { throw new Error('unavailable') }
  mock.onPost('/logout').reply(200, { data: { success: true } })
  await expect(manager.setSession(session())).rejects.toThrow('unavailable')
  expect(mock.history.post.filter(call => call.url === '/logout')).toHaveLength(1)
})

test.each([true, false])('login ownership survives rotation and changes on same-account login (persist=%s)', async persist => {
  const { sessionManager: manager, authClient: api } = createClients({ auth, storage: new MemoryStorage(), persistSession: persist })
  expect(manager.getOwner()).toBeNull()
  await manager.setSession(session())
  const owner = manager.getOwner()
  expect(owner).toMatch(/^[a-f0-9]{32}$/)
  new MockAdapter((api as any).api.client).onPost().reply(200, refreshed)
  await manager.refreshSession()
  expect(manager.getOwner()).toBe(owner)
  await manager.setSession(session('alice', 'new'))
  expect(manager.getOwner()).not.toBe(owner)
  await manager.clearSession()
  expect(manager.getOwner()).toBeNull()
})

test('reads after expiry join one rotation and never send the expired token', async () => {
  const { manager, api, mock } = fixture()
  await manager.setSession({ ...session(), expires_at: 1 })
  mock.onPost().reply(200, refreshed)
  mock.onGet('/user').reply(200, { data: { user: { id: 'alice' } } })
  const [current] = await Promise.all([api.getSession(), api.getUser()])
  expect(current?.access_token).toBe('A1')
  expect(mock.history.post).toHaveLength(1)
  expect(mock.history.get[0].headers?.Authorization).toBe('Bearer A1')
})

test('automatic renewal stays disabled after an installed session expires', async () => {
  const { sessionManager: manager } = createClients({ auth, autoRefreshToken: false })
  await manager.initialize()
  await manager.setSession({ ...session(), expires_at: 1 })
  expect(await manager.getSession()).toBeNull()
})

test.each([
  ['bare session', refreshed.data],
  ['error with data', { ...refreshed, error: { key: 'session_expired' } }]
])('native refresh rejects a malformed Pin envelope: %s', async (_, response) => {
  const { manager, mock, storage } = fixture()
  await manager.setSession(session())
  mock.onPost().reply(200, response)
  await expect(manager.refreshSession()).rejects.toThrow('Invalid refresh response')
  expect(manager.getSnapshot()).toBeNull()
  expect(storage.getItem(storageKey)).toBeNull()
})
