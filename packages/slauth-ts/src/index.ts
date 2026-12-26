// Main client creation function
export { createClients } from './createClients'

// API client exports
export { AuthApi } from './AuthApi'
export { AdminApi } from './AdminApi'
export * from './lib/session-manager'
export { TemporaryRefreshError } from './lib/session-protocol'
export { HttpClient, createHttpClient } from './lib/fetch'
export type { HttpClientConfig, RequestOptions } from './lib/fetch'

export type { SupportedStorage } from './lib/storage'
export { MemoryStorage } from './lib/storage'

// Type exports
export * from './lib/types'
export * from './lib/errors'

// Namespace exports for types
export * as Types from './lib/types'

// Utility exports
export { version } from './lib/version'
