import { createValidatedHttpClient, ValidatedApiClient } from './validated-client'
import { getStorage, SupportedStorage } from './storage'
import { withExclusiveLock } from './locks'
import { expired, nativeProtocol } from './session-protocol'
import type { Session, User } from '../types/auth-api'

export interface SessionResult<C, S> {
  credential: C
  session: S
}

export interface SessionContext<C, S> {
  readonly previous: S | null
  readonly generation: number
  guard(): void
  checkOwner(): Promise<void>
  persist(credential: C): Promise<void>
}

export interface SessionProtocol<C, S> {
  decode(value: unknown): C | null
  subject(credential: C): string
  restore(credential: C, context: SessionContext<C, S>): Promise<SessionResult<C, S>>
  renew(credential: C, context: SessionContext<C, S>): Promise<SessionResult<C, S>>
  classify(error: unknown): 'invalid' | 'unauthorized' | 'transient'
  revoke(credential: C): Promise<void>
  changed(): Error
  onReset?(): void
}

export interface SessionManagerConfig<C = Session, S = Session> {
  protocol?: SessionProtocol<C, S> | undefined
  apiKey?: string | undefined
  authBaseURL?: string | undefined
  autoRefreshToken?: boolean | undefined
  debug?: boolean | undefined
  headers?: { [key: string]: string } | undefined
  onSessionRefreshed?: ((session: S) => void) | undefined
  persistSession?: boolean | undefined
  storage?: SupportedStorage | undefined
  storageKey?: string | undefined
  timeout?: number | undefined
}

type Owned<C> = { credential: C, owner: string }
type Listener<S> = (session: S | null) => void

function newOwner(): string {
  return Array.from(crypto.getRandomValues(new Uint8Array(16)), byte => byte.toString(16).padStart(2, '0')).join('')
}

export class SessionManager<C extends object = Session, S = Session> {
  private readonly storage: SupportedStorage | undefined
  private readonly key: string
  private readonly renewalKey: string
  private readonly protocol: SessionProtocol<C, S>
  private refreshApi: ValidatedApiClient | undefined
  private readonly listeners = new Set<Listener<S>>()
  private channel?: BroadcastChannel
  private snapshot: S | null = null
  private owned: Owned<C> | undefined
  private installing: (Owned<C> & { revoking?: boolean }) | undefined
  private initialized = false
  private version = 0
  private pending: Promise<S | null> | undefined

  constructor(private readonly config: SessionManagerConfig<C, S>) {
    this.key = config.storageKey ?? 'slauth.auth:' + (config.authBaseURL ?? '').replace(/\/+$/, '')
    this.renewalKey = 'slauth:renew:' + this.key
    if (config.persistSession !== false && (config.storage || typeof window !== 'undefined')) {
      this.storage = config.storage ?? getStorage()
      if (typeof window !== 'undefined' &&
          (!globalThis.navigator?.locks?.request || typeof BroadcastChannel === 'undefined')) {
        throw new Error('Browser session storage requires Web Locks and BroadcastChannel.')
      }
    }
    if (config.protocol) {
      this.protocol = config.protocol
    } else {
      if (config.authBaseURL) this.refreshApi = createValidatedHttpClient({
        baseURL: config.authBaseURL, apiKey: config.apiKey, headers: config.headers,
        timeout: config.timeout, debug: config.debug
      })
      this.protocol = nativeProtocol(() => this.refreshApi, config.autoRefreshToken !== false) as unknown as SessionProtocol<C, S>
    }
  }

  get generation(): number { return this.version }

  guard(version: number): void {
    if (version !== this.version) throw this.protocol.changed()
  }

  getSnapshot(): S | null { return this.snapshot }

  /** Identifies a single login across token rotations. */
  getOwner(): string | null {
    return this.snapshot === null || this.installing ? null : this.owned?.owner ?? null
  }

  private publish(session: S | null) {
    if (session === this.snapshot) return
    this.snapshot = session
    for (const listener of this.listeners) listener(session)
  }

  private forget() {
    this.version++
    this.initialized = true
    this.pending = this.owned = this.installing = undefined
    this.protocol.onReset?.()
    this.publish(null)
  }

  private readonly synchronize = () => {
    if (this.owned) void this.synchronizeOwner(this.version, this.owned).catch(() => {})
  }

  subscribe(listener: Listener<S>): () => void {
    this.listeners.add(listener)
    if (this.storage && typeof window !== 'undefined' && !this.channel) {
      this.channel = new BroadcastChannel(this.key)
      this.channel.onmessage = this.synchronize
      window.addEventListener('pageshow', this.synchronize)
      document.addEventListener('visibilitychange', this.synchronize)
    }
    return () => {
      this.listeners.delete(listener)
      if (!this.listeners.size) this.disconnect()
    }
  }

  dispose(): void {
    this.listeners.clear()
    this.disconnect()
  }

  private disconnect() {
    if (this.channel) {
      window.removeEventListener('pageshow', this.synchronize)
      document.removeEventListener('visibilitychange', this.synchronize)
      this.channel.close()
      delete this.channel
    }
  }

  private notify() {
    if (typeof window === 'undefined') return
    const channel = this.channel ?? new BroadcastChannel(this.key)
    channel.postMessage(null)
    if (!this.channel) channel.close()
  }

  private locked<T>(task: () => Promise<T>) {
    return withExclusiveLock('slauth:storage:' + this.key, task)
  }

  // All reads and writes run under the short storage lock.
  private async read(): Promise<Owned<C> | undefined> {
    const raw = await this.storage!.getItem(this.key)
    if (raw === null) return
    let saved: Owned<C> | undefined
    try {
      const { owner, ...fields } = JSON.parse(raw)
      const credential = this.protocol.decode(fields)
      if (credential && typeof owner === 'string' && /^[a-f0-9]{32}$/.test(owner)) {
        saved = { credential, owner }
      }
    } catch {
      // Malformed records cannot participate in a refresh.
    }
    if (!saved) {
      await this.remove()
    }
    return saved
  }

  private async write({ credential, owner }: Owned<C>) {
    await this.storage!.setItem(this.key, JSON.stringify({ ...credential, owner }))
  }

  private async remove() {
    await this.storage!.removeItem(this.key)
    this.notify()
  }

  private same(a?: Owned<C>, b?: Owned<C>): boolean {
    return !a || !b ? a === b :
      a.owner === b.owner && this.protocol.subject(a.credential) === this.protocol.subject(b.credential)
  }

  private async checked(version: number, expected?: Owned<C>) {
    const saved = await this.read()
    this.guard(version)
    if (!this.same(expected, saved)) {
      this.forget()
      throw this.protocol.changed()
    }
    return saved
  }

  private async latest(version: number, expected: Owned<C>) {
    const saved = this.storage ? await this.locked(() => this.checked(version, expected)) : expected
    this.guard(version)
    return saved!
  }

  private async synchronizeOwner(version: number, expected: Owned<C>) {
    const saved = await this.latest(version, expected)
    this.guard(version)
    if (!this.config.protocol && !this.pending && this.owned === expected &&
        JSON.stringify(expected.credential) !== JSON.stringify(saved.credential)) {
      this.owned = saved
      this.publish(saved.credential as unknown as S)
    }
    return saved
  }

  private async save(version: number, next: Owned<C>, expected?: Owned<C>) {
    if (this.storage) await this.locked(async () => {
      await this.checked(version, expected)
      this.guard(version)
      await this.write(next)
      this.notify()
    })
    this.guard(version)
    this.owned = next
  }

  async install(result: SessionResult<C, S>, version: number): Promise<S> {
    this.guard(version)
    const expected = this.owned
    const installing: Owned<C> & { revoking?: boolean } = {
      credential: result.credential, owner: newOwner()
    }
    this.installing = installing
    const owner = ++this.version
    this.pending = undefined
    try {
      await this.save(owner, installing, expected)
      this.guard(owner)
    } catch (error) {
      try {
        if (owner === this.version) await this.detach(expected, false)
      } finally {
        if (!installing.revoking) await this.protocol.revoke(result.credential).catch(() => {})
      }
      throw error
    }
    this.initialized = true
    this.installing = undefined
    this.publish(result.session)
    return result.session
  }

  private async detach(expected: Owned<C> | undefined, clearUnknown: boolean) {
    this.forget()
    if (!this.storage || (!expected && !clearUnknown)) return
    return this.locked(async () => {
      const saved = await this.read()
      if (!saved || (expected && !this.same(saved, expected))) return
      await this.remove()
      return saved
    })
  }

  async reset(): Promise<void> {
    await this.detach(this.installing ?? this.owned, !this.initialized)
  }

  async signOut(revoke = this.protocol.revoke.bind(this.protocol)): Promise<void> {
    if (this.installing) this.installing.revoking = true
    const current = this.installing ?? this.owned
    let saved
    try {
      saved = await this.detach(current, !this.initialized)
    } catch (error) {
      if (current) await revoke(current.credential)
      throw error
    }
    const target = saved ?? current
    if (target) await revoke(target.credential)
  }

  private async run(version: number, expected: Owned<C>, restoring: boolean) {
    const saved = await this.latest(version, expected)
    this.guard(version)
    this.owned = saved
    const context: SessionContext<C, S> = {
      previous: this.snapshot,
      generation: version,
      guard: () => this.guard(version),
      checkOwner: async () => { await this.latest(version, saved) },
      persist: async credential => {
        this.guard(version)
        if (this.protocol.subject(credential) !== this.protocol.subject(saved.credential)) throw this.protocol.changed()
        await this.save(version, { owner: saved.owner, credential }, saved)
      }
    }
    const changed = JSON.stringify(expected.credential) !== JSON.stringify(saved.credential)
    let result: SessionResult<C, S>
    try {
      result = restoring || changed
        ? await this.protocol.restore(saved.credential, context)
        : await this.protocol.renew(saved.credential, context)
    } catch (error) {
      this.guard(version)
      const kind = this.protocol.classify(error)
      if (kind !== 'transient') {
        await this.detach(saved, false)
        if (restoring && kind === 'unauthorized') return null
      }
      throw error
    }
    this.guard(version)
    if (this.protocol.subject(result.credential) !== this.protocol.subject(saved.credential)) {
      await this.detach(saved, false)
      throw this.protocol.changed()
    }
    if (result.credential === saved.credential) await context.checkOwner()
    else await context.persist(result.credential)
    this.guard(version)
    this.initialized = true
    this.publish(result.session)
    if (!restoring || result.credential !== saved.credential) this.config.onSessionRefreshed?.(result.session)
    return result.session
  }

  private async start(restoring: boolean) {
    const version = this.version
    const expected = this.owned ?? (this.storage ? await this.locked(() => this.read()) : undefined)
    this.guard(version)
    if (!expected) {
      this.initialized = true
      return null
    }
    this.owned = expected
    const run = () => this.run(version, expected, restoring)
    return this.storage
      ? withExclusiveLock(this.renewalKey, run) : run()
  }

  private singleFlight(restoring: boolean): Promise<S | null> {
    if (this.pending) return this.pending
    const work = this.start(restoring).finally(() => {
      if (this.pending === work) this.pending = undefined
    })
    return this.pending = work
  }

  async restore(): Promise<S | null> {
    if (this.initialized) return this.snapshot
    return this.singleFlight(true)
  }

  async current(renewIf?: (credential: C, session: S) => boolean): Promise<SessionResult<C, S> | null> {
    const version = this.version
    if (this.pending) await this.pending
    else if (this.owned && this.snapshot !== null && renewIf?.(this.owned.credential, this.snapshot)) {
      await this.singleFlight(false)
    }
    this.guard(version)
    if (!this.owned || this.snapshot === null) return null
    const saved = await this.synchronizeOwner(version, this.owned)
    this.guard(version)
    return { credential: saved.credential, session: this.snapshot }
  }

  async refreshSession(): Promise<S | null> {
    if (this.initialized && !this.owned) return null
    return this.singleFlight(false)
  }

  bindRefreshClient(client: ValidatedApiClient) { this.refreshApi = client }

  registerTokenConsumer(this: SessionManager<Session, Session>, consume: (token: string | null) => void) {
    consume(this.snapshot?.access_token ?? null)
    return this.subscribe(session => consume(session?.access_token ?? null))
  }

  async initialize(): Promise<void> { await this.restore() }

  async getSession(): Promise<S | null> {
    try {
      if (!this.initialized) return await this.restore()
      if (!this.config.protocol && this.owned && expired(this.owned.credential as Session)) {
        return await this.singleFlight(true)
      }
      return (await this.current())?.session ?? null
    } catch (error) {
      if (!this.config.protocol && this.initialized && !this.owned) return null
      throw error
    }
  }

  async getAccessToken(this: SessionManager<Session, Session>): Promise<string | null> {
    return (await this.getSession())?.access_token ?? null
  }

  async getUser(this: SessionManager<Session, Session>): Promise<User | null> {
    return (await this.getSession())?.user ?? null
  }

  async hasSession() { return (await this.getSession()) !== null }

  async setSession(this: SessionManager<Session, Session>, session: Session | null, version = this.version) {
    this.guard(version)
    if (!session) return this.clearSession()
    if (!session.access_token) throw new Error('No access token in session')
    if (!this.initialized && !this.owned && this.storage) {
      const saved = await this.locked(() => this.read())
      this.guard(version)
      this.owned = saved
    }
    await this.install({ credential: session, session }, version)
  }

  async clearSession() { await this.detach(this.installing ?? this.owned, !this.initialized) }
}
