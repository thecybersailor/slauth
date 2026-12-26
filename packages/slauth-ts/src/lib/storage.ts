/** Override the default store for persistence. Values contain credentials. */
export interface SupportedStorage {
  getItem(key: string): string | null | Promise<string | null>
  setItem(key: string, value: string): void | Promise<void>
  removeItem(key: string): void | Promise<void>
}

export class MemoryStorage implements SupportedStorage {
  private readonly store = new Map<string, string>()

  getItem(key: string): string | null {
    return this.store.get(key) ?? null
  }

  setItem(key: string, value: string): void {
    this.store.set(key, value)
  }

  removeItem(key: string): void {
    this.store.delete(key)
  }

  clear(): void {
    this.store.clear()
  }
}

/** Browser credentials survive reloads. Server requests must never share defaults. */
export function getStorage(): SupportedStorage {
  if (typeof window === 'undefined') return new MemoryStorage()
  const store = window.localStorage
  if (!store) throw new Error('Browser localStorage is unavailable. Provide session storage explicitly.')
  return store
}
