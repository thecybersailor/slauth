type LockState = {
  tails: Map<string, Promise<void>>
}

const LOCK_STATE_SYMBOL = Symbol.for('@cybersailor/slauth-ts:lock-state')

function getLockState(): LockState {
  const globalAny = globalThis as any
  if (!globalAny[LOCK_STATE_SYMBOL]) {
    globalAny[LOCK_STATE_SYMBOL] = { tails: new Map<string, Promise<void>>() } satisfies LockState
  }
  return globalAny[LOCK_STATE_SYMBOL] as LockState
}

async function withInProcessExclusiveLock<T>(lockKey: string, fn: () => Promise<T>): Promise<T> {
  const state = getLockState()
  const previous = state.tails.get(lockKey) ?? Promise.resolve()

  let release!: () => void
  const current = new Promise<void>((resolve) => {
    release = resolve
  })

  const tail = previous.then(() => current)
  state.tails.set(lockKey, tail)

  await previous
  try {
    return await fn()
  } finally {
    release()
    if (state.tails.get(lockKey) === tail) {
      state.tails.delete(lockKey)
    }
  }
}

export async function withExclusiveLock<T>(lockKey: string, fn: () => Promise<T>): Promise<T> {
  if (typeof window !== 'undefined') {
    return navigator.locks.request(lockKey, fn)
  }
  return withInProcessExclusiveLock(lockKey, fn)
}
