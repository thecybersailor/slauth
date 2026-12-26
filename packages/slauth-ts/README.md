# @cybersailor/slauth-ts

Official TypeScript client library for slauth.

## Installation

```bash
npm install @cybersailor/slauth-ts
```

## Quick Start

#开发衍生# To observe Slauth session changes, subscribe to the manager returned by [createClients](src/createClients.ts).

```typescript
import { createClients } from '@cybersailor/slauth-ts'

const { authClient, sessionManager } = createClients({
  auth: { url: 'https://example.org/auth' }
})
if (!authClient) throw new Error('Auth client unavailable')
const stop = sessionManager.subscribe(session => console.log(Boolean(session)))
if (!await authClient.getSession()) {
  await authClient.signInWithPassword({
    email: 'user@example.com',
    password: 'Password123!'
  })
}
stop()
```

## Features

- ✅ Email/Password Authentication
- ✅ OAuth Providers (Google, GitHub, etc.)
- ✅ OTP Authentication
- ✅ Multi-Factor Authentication (MFA)
- ✅ Session Management
- ✅ Auto Token Refresh
- ✅ Automatic Token Injection for API Calls
- ✅ TypeScript Support

## API Reference

### Authentication Methods

- `signUp(credentials)` - Create a new user account
- `signInWithPassword(credentials)` - Sign in with email/password
- `signInWithOtp(credentials)` - Sign in with OTP
- `signInWithOAuth(provider)` - Sign in with OAuth provider
- `signOut()` - Sign out current user
- `refreshSession()` - Refresh current session
- `getSession()` - Resolve current session after initialization/refresh
- `isAuthenticated()` - Resolve whether a session exists

### User Management

- `getUser()` - Get current user
- `updateUser(attributes)` - Update user attributes

### Session Model

#用户主张# Use browser `localStorage` by default. The Slauth TypeScript library manages the entire session lifecycle.

#开发衍生# To isolate credentials and serialize rotation, [SessionManager](src/lib/session-manager.ts) applies these rules.

- Browser storage contains sensitive JSON accessible to scripts on the same origin. The default key uses the auth service URL. Use distinct `storageKey` values when multiple clients share that URL and need separate sessions. Supply a synchronous or asynchronous [SupportedStorage](src/lib/storage.ts) to override the store. Browser persistence requires Web Locks and BroadcastChannel. Unavailable storage or coordination APIs produce errors.
- Node and server rendering keep state private to each manager by default. Explicit stores shared within a process use an in-process lock. Set `persistSession: false` for an isolated in-memory session in any environment.
- Auth and admin clients share one manager. Await `getSession()` for restoration. Use `getSnapshot()` for the current in-memory value and `subscribe()` for changes. Compare `getOwner()` before and after asynchronous work to detect a replacement login, including a new login by the same user. This opaque identifier stays stable through rotation and returns `null` without an active session. Call `sessionManager.dispose()` when discarding the clients to release browser listeners.
- Automatic refresh defaults to enabled. Initialization, reads of expired sessions through `getSession()`, manual refresh and HTTP 401 recovery share one renewal per manager. A separate short storage lock lets logout or a new login invalidate pending work. Tabs exchange change notifications without credentials. A stale request cannot retry under a replacement login.
- The [native protocol](src/lib/session-protocol.ts) reads the session from `data.session` in a successful Pin response without an error. A rejected refresh credential or malformed success response clears the matching login. A network failure or HTTP 503 raises `TemporaryRefreshError` and preserves credentials for retry. See [lifecycle tests](src/lib/__tests__/session-lifecycle.test.ts).
- For a custom protocol, supply `SessionProtocol<C, S>` to `SessionManager<C, S>`. The manager stores the fields of credential object `C` plus its reserved `owner` field. Only memory holds session `S`. Use `context.persist()` to checkpoint a request identifier before rotation and `context.checkOwner()` before retrying.

### MFA Methods

- `mfa.enroll(params)` - Enroll MFA factor
- `mfa.challenge(params)` - Create MFA challenge
- `mfa.verify(params)` - Verify MFA challenge
- `mfa.listFactors()` - List user's MFA factors

## Making API Calls with Automatic Token Management

When building your application, you'll need to make authenticated API calls to your backend. Instead of manually managing access tokens and handling token refresh, you can use `authClient.request` which automatically:

- **Attaches the access token** to all requests
- **Refreshes expired tokens** automatically when receiving 401 errors
- **Retries failed requests** after successful token refresh
- **Synchronizes token state** with the auth session

### Basic Usage

Replace your axios calls with `authClient.request`:

```typescript
import { createClients } from '@cybersailor/slauth-ts'

const { authClient } = createClients({
  auth: { url: 'http://localhost:8080/auth' },
  autoRefreshToken: true, // Enable automatic token refresh
  persistSession: true,
})

// After user signs in
await authClient.signInWithPassword({
  email: 'user@example.com',
  password: 'Password123!'
})

const session = await authClient.getSession()
if (!session) {
  throw new Error('session unavailable')
}

// Use authClient.request instead of axios for your API calls
// The access token is automatically attached to the request
const response = await authClient.request.get('/api/user/profile')
const userProfile = response.data

// POST request with automatic token injection
const createResult = await authClient.request.post('/api/orders', {
  productId: '123',
  quantity: 2
})

// PUT, PATCH, DELETE are also supported
await authClient.request.put('/api/user/settings', { theme: 'dark' })
await authClient.request.patch('/api/user/preferences', { notifications: true })
await authClient.request.delete('/api/user/data')
```

### Migration from Axios

If you're currently using axios, the migration is straightforward:

```typescript
// ❌ Before: Manual token management
const response = await axios.get('/api/user/profile', {
  headers: {
    Authorization: `Bearer ${accessToken}`
  }
})

// ✅ After: Automatic token management
const response = await authClient.request.get('/api/user/profile')
```

### How It Works

1. **Token Injection**: When you call `authClient.request.get()`, `post()`, etc., the current access token from the session is automatically added to the `Authorization` header.

2. **Automatic Refresh**: If the API returns a 401 Unauthorized error:
   - The SDK automatically attempts to refresh the token using the refresh token
   - If refresh succeeds, the original request is retried automatically
   - Your application code doesn't need to handle token refresh logic

3. **Session Synchronization**: The `request` client is synchronized with the auth session. When tokens are refreshed, both the auth session and the request client are updated automatically.

### Error Handling

#开发衍生# Handle [HTTP authorization failures](src/lib/fetch.ts) separately from temporary refresh errors so an outage does not force a new login.

```typescript
const { authClient } = createClients({
  auth: { url: 'http://localhost:8080/auth' },
  autoRefreshToken: true,
  onUnauthorized: () => {
    // Called for an unresolved authorization failure
    console.log('User session expired')
    // Redirect to login page
    window.location.href = '/login'
  },
  onSessionRefreshed: (session) => {
    // Called when token is successfully refreshed
    console.log('Session refreshed')
  },
  onAuthError: (error) => {
    // Called for general authentication errors
    console.error('Auth error:', error)
  }
})
```

### Request Options

The request methods accept the same options as axios:

```typescript
// GET with query parameters
const response = await authClient.request.get('/api/users', {
  params: {
    page: 1,
    limit: 10
  }
})

// POST with custom headers
const result = await authClient.request.post('/api/upload', formData, {
  headers: {
    'Content-Type': 'multipart/form-data'
  },
  timeout: 30000
})
```

### Full Example

```typescript
import { createClients } from '@cybersailor/slauth-ts'

// Initialize clients
const { authClient } = createClients({
  auth: { url: 'http://localhost:8080/auth' },
  autoRefreshToken: true,
  persistSession: true,
  onUnauthorized: () => {
    // Handle session expiration
    router.push('/login')
  }
})

// Sign in
await authClient.signInWithPassword({
  email: 'user@example.com',
  password: 'Password123!'
})

// Make authenticated API calls
async function fetchUserData() {
  const response = await authClient.request.get('/api/user/profile')
  return response.data
}

async function updateUserProfile(updates: any) {
  const response = await authClient.request.put('/api/user/profile', updates)
  return response.data
}

async function createOrder(orderData: any) {
  const response = await authClient.request.post('/api/orders', orderData)
  return response.data
}
```

## License

MIT
