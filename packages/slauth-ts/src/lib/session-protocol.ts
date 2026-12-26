import type { SessionProtocol } from './session-manager'
import type { ValidatedApiClient } from './validated-client'
import type { Session, SignOutRequest, SuccessResponse } from '../types/auth-api'
import * as Schemas from '../schemas/auth-api.schemas'

export class TemporaryRefreshError extends Error {}
class InvalidRefreshError extends Error {}

export async function logout(client: ValidatedApiClient, credential: Session, options: SignOutRequest = {}): Promise<SuccessResponse> {
  const { data, error } = await client.postWithValidation<SuccessResponse>(
    '/logout', { scope: options.scope }, Schemas.SignOutRequestSchema, Schemas.SuccessResponseSchema,
    { headers: { Authorization: 'Bearer ' + credential.access_token }, _skipAutoRefresh: true }
  )
  if (error || !data) throw error ?? { message: 'No data returned', key: 'no_data' }
  return data
}

export function expired(credential: Session): boolean {
  return credential.expires_at !== undefined && credential.expires_at <= Date.now() / 1000
}

export function nativeProtocol(api: () => ValidatedApiClient | undefined, auto: boolean): SessionProtocol<Session, Session> {
  return {
    decode(value) {
      const parsed = Schemas.SessionSchema.safeParse(value)
      return parsed.success && parsed.data.access_token ? value as Session : null
    },
    subject: session => session.user?.id ?? '',
    changed: () => Object.assign(new Error('The session has changed.'), { key: 'session_changed' }),
    classify: error => error instanceof InvalidRefreshError ? 'unauthorized' : 'transient',
    async revoke(credential) {
      const client = api()
      if (client) await logout(client, credential)
    },
    async restore(credential, context) {
      if (expired(credential)) {
        if (!auto) throw new InvalidRefreshError('Session expired')
        return this.renew(credential, context)
      }
      return { credential, session: credential }
    },
    async renew(credential) {
      const client = api()
      if (!credential.refresh_token) throw new InvalidRefreshError('No refresh token')
      if (!client) throw new TemporaryRefreshError('No refresh client')
      const response = await client.fetch('/token?grant_type=refresh_token', {
        method: 'POST', data: { refresh_token: credential.refresh_token }
      }).catch(() => { throw new TemporaryRefreshError('Cannot reach the auth service') })
      if ([400, 401, 403].includes(response.status)) throw new InvalidRefreshError('Invalid refresh token')
      if (response.status !== 200) throw new TemporaryRefreshError('Refresh failed')
      if (response.data?.error != null) throw new InvalidRefreshError('Invalid refresh response')
      const body = Schemas.AuthDataSchema.safeParse(response.data?.data)
      const session = body.success && body.data.session
      if (!session || !session.access_token) throw new InvalidRefreshError('Invalid refresh response')
      return { credential: session as Session, session: session as Session }
    }
  }
}
