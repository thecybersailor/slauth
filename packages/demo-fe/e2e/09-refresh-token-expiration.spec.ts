import { test, expect } from './fixtures/base.fixtures.js'
import { clearAuthState } from './helpers/auth.helper.js'
import { testConfig, TEST_IDS } from './fixtures/test-data.js'

test.describe('Refresh Token Expiration and Callbacks', () => {
  test.beforeEach(async ({ page }) => {
    await page.goto(`${testConfig.baseUrl}/auth/signin`)
    await clearAuthState(page)
  })

  test('Refresh token works before expiration with callback verification', async ({ page, testContext }) => {
    let userEmail: string
    let userPassword: string

    await test.step('Read user info from TestContext', async () => {
      const email = testContext.get<string>('auth.email')
      const password = testContext.get<string>('auth.password')
      const testStatus = testContext.get<string>('test.status')
      
      const validStatuses = ['email_confirmed_and_signin_completed', 'signin_completed', 'signup_completed_pending_confirmation']

      if (!email || !password || !validStatuses.includes(testStatus)) {
        console.log('⚠️ No valid user info found in TestContext or incorrect user status')
        console.log(`   📧 Email: ${email || 'none'}`)
        console.log(`   🔑 Password: ${password ? 'exists' : 'none'}`)
        console.log(`   📊 Test Status: ${testStatus || 'none'}`)
        console.log('   Please run 01-complete-signup-flow.spec.ts test first')
        test.skip()
        return
      }
      
      userEmail = email
      userPassword = password
      
      console.log(`🔍 Read user info from TestContext:`)
      console.log(`   📧 Email: ${email}`)
      console.log(`   🔑 Password: ${password.substring(0, 8)}...`)
    })

    await test.step('Configure session time-box to 10 seconds', async () => {
      const configResult = await page.evaluate(async (backendUrl) => {
        const response = await fetch(`${backendUrl}/admin/config`, {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            config: {
              session_config: {
                time_box_user_sessions: 10
              }
            }
          })
        })
        return {
          status: response.status,
          ok: response.ok
        }
      }, testConfig.backendUrl)

      expect(configResult.ok).toBe(true)
      console.log('✅ Session time-box configured to 10 seconds')
    })

    await test.step('Login with valid credentials', async () => {
      await page.goto(`${testConfig.baseUrl}/auth/signin`)
      
      await page.getByTestId(TEST_IDS.SIGNIN_EMAIL).locator('input').fill(userEmail)
      await page.getByTestId(TEST_IDS.SIGNIN_PASSWORD).locator('input').fill(userPassword)
      await page.getByTestId(TEST_IDS.SIGNIN_BUTTON).click()
      
      await page.waitForURL(/\/dashboard/, { timeout: 10000 })
      await expect(page.getByTestId(TEST_IDS.DASHBOARD_TITLE)).toBeVisible({ timeout: 5000 })
      
      console.log('✅ Login successful')
    })

    await test.step('Renew through the dashboard and observe the callback', async () => {
      const count = await page.evaluate(() => (window as any).__authCallbacks.onSessionRefreshed)
      const response = page.waitForResponse(/\/token\?grant_type=refresh_token/)
      await page.getByTestId('refresh-session-button').click()
      expect((await response).status()).toBe(200)
      await expect.poll(() => page.evaluate(() => (window as any).__authCallbacks.onSessionRefreshed)).toBe(count + 1)
    })

    await test.step('Restore the renewed session', async () => {
      await page.reload()
      await expect(page.getByTestId(TEST_IDS.USER_EMAIL)).toHaveText(userEmail)
    })

    await test.step('Reset session config to default', async () => {
      await page.evaluate(async (backendUrl) => {
        await fetch(`${backendUrl}/admin/config`, {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            config: {
              session_config: {
                time_box_user_sessions: 0
              }
            }
          })
        })
      }, testConfig.backendUrl)
      console.log('✅ Session config reset to default')
    })
  })

  test('Refresh token fails after expiration', async ({ page, testContext }) => {
    let userEmail: string
    let userPassword: string

    await test.step('Read user info from TestContext', async () => {
      const email = testContext.get<string>('auth.email')
      const password = testContext.get<string>('auth.password')
      const testStatus = testContext.get<string>('test.status')
      
      const validStatuses = ['email_confirmed_and_signin_completed', 'signin_completed', 'signup_completed_pending_confirmation']

      if (!email || !password || !validStatuses.includes(testStatus)) {
        console.log('⚠️ No valid user info found in TestContext or incorrect user status')
        test.skip()
        return
      }
      
      userEmail = email
      userPassword = password
      
      console.log(`🔍 Read user info from TestContext:`)
      console.log(`   📧 Email: ${email}`)
    })

    await test.step('Configure session time-box to 2 seconds', async () => {
      const configResult = await page.evaluate(async (backendUrl) => {
        const response = await fetch(`${backendUrl}/admin/config`, {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            config: {
              session_config: {
                time_box_user_sessions: 2
              }
            }
          })
        })
        return {
          status: response.status,
          ok: response.ok
        }
      }, testConfig.backendUrl)

      expect(configResult.ok).toBe(true)
      console.log('✅ Session time-box configured to 2 seconds')
    })

    await test.step('Login with valid credentials', async () => {
      await page.goto(`${testConfig.baseUrl}/auth/signin`)
      
      await page.getByTestId(TEST_IDS.SIGNIN_EMAIL).locator('input').fill(userEmail)
      await page.getByTestId(TEST_IDS.SIGNIN_PASSWORD).locator('input').fill(userPassword)
      await page.getByTestId(TEST_IDS.SIGNIN_BUTTON).click()
      
      await page.waitForURL(/\/dashboard/, { timeout: 10000 })
      await expect(page.getByTestId(TEST_IDS.DASHBOARD_TITLE)).toBeVisible({ timeout: 5000 })
      
      console.log('✅ Login successful')
    })

    await page.waitForFunction(start => Date.now() >= start + 2100, Date.now())
    await test.step('Reject the expired refresh and require login on reload', async () => {
      const response = page.waitForResponse(/\/token\?grant_type=refresh_token/)
      await page.getByTestId('refresh-session-button').click()
      const rejected = await response
      expect(rejected.status()).toBe(401)
      expect((await rejected.json()).error.key).toBe('auth.session_expired')
      await expect(page.getByTestId('refresh-session-button')).toBeHidden()
      await page.reload()
      await expect(page.getByTestId(TEST_IDS.SIGNIN_EMAIL)).toBeVisible()
    })

    await test.step('Reset session config to default', async () => {
      await page.evaluate(async (backendUrl) => {
        await fetch(`${backendUrl}/admin/config`, {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            config: {
              session_config: {
                time_box_user_sessions: 0
              }
            }
          })
        })
      }, testConfig.backendUrl)
      console.log('✅ Session config reset to default')
    })
  })

  test('Verify SDK callbacks with auto-refresh enabled', async ({ page, testContext }) => {
    let userEmail: string
    let userPassword: string

    await test.step('Read user info from TestContext', async () => {
      const email = testContext.get<string>('auth.email')
      const password = testContext.get<string>('auth.password')
      const testStatus = testContext.get<string>('test.status')
      
      const validStatuses = ['email_confirmed_and_signin_completed', 'signin_completed', 'signup_completed_pending_confirmation']

      if (!email || !password || !validStatuses.includes(testStatus)) {
        console.log('⚠️ No valid user info found in TestContext or incorrect user status')
        test.skip()
        return
      }
      
      userEmail = email
      userPassword = password
      
      console.log(`🔍 Read user info from TestContext:`)
      console.log(`   📧 Email: ${email}`)
    })

    await test.step('Navigate to app and verify callback tracking is ready', async () => {
      await page.goto(`${testConfig.baseUrl}/auth/signin`)
      
      // Wait for auth module to load
      await page.waitForTimeout(1000)
      
      const callbackStatus = await page.evaluate(() => {
        return {
          hasCallbacks: !!(window as any).__authCallbacks,
          initialCounts: (window as any).__authCallbacks
        }
      })

      expect(callbackStatus.hasCallbacks).toBe(true)
      console.log('✅ Callback tracking is ready:', callbackStatus.initialCounts)
    })

    await test.step('Configure session time-box to 5 seconds', async () => {
      const configResult = await page.evaluate(async (backendUrl) => {
        const response = await fetch(`${backendUrl}/admin/config`, {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            config: {
              session_config: {
                time_box_user_sessions: 5
              }
            }
          })
        })
        return { ok: response.ok }
      }, testConfig.backendUrl)

      expect(configResult.ok).toBe(true)
      console.log('✅ Session time-box configured to 5 seconds')
    })

    await test.step('Reset callback counters before signin', async () => {
      await page.evaluate(() => {
        const win = window as any
        if (win.__authCallbacks) {
          win.__authCallbacks.onSessionRefreshed = 0
          win.__authCallbacks.onUnauthorized = 0
          win.__authCallbacks.onAuthError = 0
          win.__authCallbacks.callHistory = []
        }
      })
      console.log('✅ Callback counters reset')
    })

    await test.step('Sign in using UI', async () => {
      await page.getByTestId(TEST_IDS.SIGNIN_EMAIL).locator('input').fill(userEmail)
      await page.getByTestId(TEST_IDS.SIGNIN_PASSWORD).locator('input').fill(userPassword)
      await page.getByTestId(TEST_IDS.SIGNIN_BUTTON).click()
      
      await page.waitForURL(/\/dashboard/, { timeout: 10000 })
      await expect(page.getByTestId(TEST_IDS.DASHBOARD_TITLE)).toBeVisible({ timeout: 5000 })
      
      console.log('✅ Sign in successful')
    })

    await test.step('Check callback counts after initial login', async () => {
      const callbacks = await page.evaluate(() => {
        return (window as any).__authCallbacks
      })
      
      console.log('📊 Callback counts after login:')
      console.log(`   onSessionRefreshed: ${callbacks.onSessionRefreshed}`)
      console.log(`   onUnauthorized: ${callbacks.onUnauthorized}`)
      console.log(`   onAuthError: ${callbacks.onAuthError}`)
    })

    await test.step('Renew through the dashboard and observe the callback', async () => {
      const count = await page.evaluate(() => (window as any).__authCallbacks.onSessionRefreshed)
      const response = page.waitForResponse(/\/token\?grant_type=refresh_token/)
      await page.getByTestId('refresh-session-button').click()
      expect((await response).status()).toBe(200)
      await expect.poll(() => page.evaluate(() => (window as any).__authCallbacks.onSessionRefreshed)).toBe(count + 1)
    })

    await page.waitForFunction(start => Date.now() >= start + 5100, Date.now())
    await test.step('Reject the expired refresh and require login on reload', async () => {
      const response = page.waitForResponse(/\/token\?grant_type=refresh_token/)
      await page.getByTestId('refresh-session-button').click()
      const rejected = await response
      expect(rejected.status()).toBe(401)
      expect((await rejected.json()).error.key).toBe('auth.session_expired')
      await expect(page.getByTestId('refresh-session-button')).toBeHidden()
      await page.reload()
      await expect(page.getByTestId(TEST_IDS.SIGNIN_EMAIL)).toBeVisible()
    })

    await test.step('Reset session config to default', async () => {
      await page.evaluate(async (backendUrl) => {
        await fetch(`${backendUrl}/admin/config`, {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            config: {
              session_config: {
                time_box_user_sessions: 0
              }
            }
          })
        })
      }, testConfig.backendUrl)
      console.log('✅ Session config reset to default')
    })
  })
})

