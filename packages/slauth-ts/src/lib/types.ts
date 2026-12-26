import type { AuthError } from './errors'
import type { Session, User } from '../types/auth-api'
import type { AdminUserResponse } from '../types/admin-api'
import type { SupportedStorage } from './storage'

// Re-export AuthError for convenience
export type { AuthError }

// Re-export Session type for convenience
export type { Session }

// Re-export User type for convenience
export type { User }

// Re-export AdminUserResponse for convenience
export type { AdminUserResponse }


/** Authentication change events */
export type AuthChangeEvent =
  | 'INITIAL_SESSION'
  | 'SIGNED_IN'
  | 'SIGNED_OUT'
  | 'TOKEN_REFRESHED'
  | 'USER_UPDATED'
  | 'PASSWORD_RECOVERY'
  | 'MFA_CHALLENGE_VERIFIED'
  | 'AUTH_ID_TOKEN'
  | 'AUTH_PKCE'

/** Service configuration */
export interface ServiceConfig {
  /** Complete URL for the service */
  url: string
}

/** Client configuration options */
export interface ClientsConfig {
  /** Auth service configuration */
  auth?: ServiceConfig
  /** Admin service configuration */
  admin?: ServiceConfig
  /** API key for authentication */
  apiKey?: string
  /** Additional headers to send with requests */
  headers?: { [key: string]: string }
  /** Auto refresh tokens before expiry */
  autoRefreshToken?: boolean
  /** Persist in browser localStorage or the configured store */
  persistSession?: boolean
  /** Override browser localStorage or provide persistence outside a browser. */
  storage?: SupportedStorage
  /** Storage key for session persistence */
  storageKey?: string
  /** Debug mode */
  debug?: boolean
  /** Request timeout */
  timeout?: number
  /** Callback when 401 unauthorized error occurs or refresh fails */
  onUnauthorized?: () => void
  /** Callback when session is refreshed successfully */
  onSessionRefreshed?: (session: Session) => void
  /** Callback for general auth errors */
  onAuthError?: (error: AuthError) => void
}
