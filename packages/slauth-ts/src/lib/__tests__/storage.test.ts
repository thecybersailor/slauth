import { MemoryStorage, SessionManager } from '../../index'

const session = { access_token: 'example', refresh_token: 'other', user: { id: '1' } }
const storageKey = 'test'

afterEach(() => {
  for (const key of ['window', 'navigator', 'BroadcastChannel']) Reflect.deleteProperty(globalThis, key)
})

function browser(window: object) {
  Object.assign(globalThis, {
    window,
    navigator: { locks: { request: (_name: string, callback: () => Promise<void>) => callback() } },
    BroadcastChannel: class {
      postMessage(data: unknown) { expect(data).toBeNull() }
      close() {}
    }
  })
}

test('browser localStorage survives reload and accepts explicit injection', async () => {
  const localStorage = new MemoryStorage()
  browser({ localStorage })
  const manager = new SessionManager({ storageKey })
  await manager.setSession(session)
  expect(JSON.parse(localStorage.getItem(storageKey)!)).toMatchObject(session)
  expect(await new SessionManager({ storageKey }).getSession()).toEqual(session)
  expect(await new SessionManager({ storageKey, storage: localStorage }).getSession()).toEqual(session)
  expect(await new SessionManager({ storageKey, persistSession: false }).getSession()).toBeNull()
})

test('awaits an injected async session store', async () => {
  const values = new Map<string, string>()
  const manager = new SessionManager({ storage: {
    async getItem(key) { return values.get(key) ?? null },
    async setItem(key, value) { await Promise.resolve(); values.set(key, value) },
    async removeItem(key) { await Promise.resolve(); values.delete(key) }
  } })
  await manager.setSession(session)
  expect(values.size).toBe(1)
  expect(await manager.getSession()).toEqual(session)
  await manager.clearSession()
  expect(values.size).toBe(0)
})

test('browser storage failures are visible and injected storage bypasses localStorage access', async () => {
  browser({ get localStorage() { throw new Error('unavailable') } })
  expect(() => new SessionManager({})).toThrow('unavailable')
  expect(await new SessionManager({ storage: new MemoryStorage() }).getSession()).toBeNull()
})

test.each(['navigator', 'BroadcastChannel'])('shared browser persistence requires %s', key => {
  browser({ localStorage: new MemoryStorage() })
  Reflect.deleteProperty(globalThis, key)
  expect(() => new SessionManager({})).toThrow(/Web Locks and BroadcastChannel/)
})
