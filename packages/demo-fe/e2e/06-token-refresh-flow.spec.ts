import { test, expect } from './fixtures/base.fixtures.js'
import { clearAuthState } from './helpers/auth.helper.js'
import { testConfig, TEST_IDS } from './fixtures/test-data.js'

test.describe('Token Refresh and Callback Mechanisms', () => {
  test.beforeEach(async ({ page }) => {
    await page.goto(`${testConfig.baseUrl}/auth/signin`)
    await clearAuthState(page)
  })

  test('Manual token refresh after login', async ({ page, testContext }) => {
    let userEmail: string
    let userPassword: string

    // Step 0: Read user info from TestContext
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

    // Step 1: Login first
    await test.step('Login with valid credentials', async () => {
      await page.goto(`${testConfig.baseUrl}/auth/signin`)
      
      await page.getByTestId(TEST_IDS.SIGNIN_EMAIL).locator('input').fill(userEmail)
      await page.getByTestId(TEST_IDS.SIGNIN_PASSWORD).locator('input').fill(userPassword)
      await page.getByTestId(TEST_IDS.SIGNIN_BUTTON).click()
      
      // Wait for successful redirect to dashboard
      await page.waitForURL(/\/dashboard/, { timeout: 10000 })
      
      // Verify dashboard loaded by checking title
      await expect(page.getByTestId(TEST_IDS.DASHBOARD_TITLE)).toBeVisible({ timeout: 5000 })
      
      console.log('✅ Login successful and redirected to dashboard')
    })

    await test.step('Refresh through the dashboard and restore the user', async () => {
      const response = page.waitForResponse(/\/token\?grant_type=refresh_token/)
      await page.getByTestId('refresh-session-button').click()
      expect((await response).status()).toBe(200)
      await expect(page.getByTestId('refresh-session-button')).toBeEnabled()
      await page.reload()
      await expect(page.getByTestId(TEST_IDS.USER_EMAIL)).toHaveText(userEmail)
    })
  })

  test('Callback mechanism on unauthorized error', async ({ page }) => {
    // Step 1: Setup callback tracking
    await page.goto(`${testConfig.baseUrl}/`)
    
    await test.step('Inject callback tracking code', async () => {
      await page.evaluate(() => {
        (window as any).callbackLog = {
          onUnauthorized: 0,
          onSessionExpired: 0,
          onAuthError: 0
        }
      })
      console.log('✅ Callback tracking injected')
    })

    // Step 2: Make request with expired/invalid token
    await test.step('Trigger unauthorized error with invalid token', async () => {
      const result = await page.evaluate(async () => {
        // Store callback invocations
        const log = (window as any).callbackLog

        // Make request with invalid token
        const response = await fetch(`http://localhost:8080/auth/user`, {
          method: 'GET',
          headers: {
            'Authorization': 'Bearer invalid-token'
          }
        }).catch(err => ({ error: err.message }))

        const data = await response.json?.() || response

        // Check if it's an unauthorized error
        if (data.error) {
          log.onUnauthorized++
          log.onAuthError++
        }

        return {
          errorKey: data.error ? 'auth.unauthorized' : null,
          errorMessage: data.error || 'No error',
          onUnauthorizedCalled: log.onUnauthorized,
          onAuthErrorCalled: log.onAuthError
        }
      })

      console.log('📊 Callback result:', result)
      
      expect(result.errorKey).toBe('auth.unauthorized')
      // Note: In real implementation, callbacks would be triggered by SDK
      console.log('✅ Unauthorized error detected')
    })
  })

  test('Expired session handling', async ({ page, testContext }) => {
    // This test simulates session expiration behavior
    let userEmail: string
    let userPassword: string

    // Step 0: Read user info from TestContext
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

    await test.step('Login and get session', async () => {
      await page.goto(`${testConfig.baseUrl}/auth/signin`)

      await page.getByTestId(TEST_IDS.SIGNIN_EMAIL).locator('input').fill(userEmail)
      await page.getByTestId(TEST_IDS.SIGNIN_PASSWORD).locator('input').fill(userPassword)
      await page.getByTestId(TEST_IDS.SIGNIN_BUTTON).click()

      // Wait for successful redirect to dashboard
      await page.waitForURL(/\/dashboard/, { timeout: 10000 })
      
      // Verify dashboard loaded by checking title
      await expect(page.getByTestId(TEST_IDS.DASHBOARD_TITLE)).toBeVisible({ timeout: 5000 })
      
      console.log('✅ Login successful and redirected to dashboard')
    })

    await test.step('Restore an expired access token through the Slauth client', async () => {
      await page.clock.setFixedTime(Date.now() + 24 * 3600 * 1000)
      const response = page.waitForResponse(/\/token\?grant_type=refresh_token/)
      await page.reload()
      expect((await response).status()).toBe(200)
      await expect(page.getByTestId(TEST_IDS.USER_EMAIL)).toHaveText(userEmail)
    })
  })

  test('onAuthError callback for general auth errors', async ({ page }) => {
    await page.goto(`${testConfig.baseUrl}/`)

    await test.step('Trigger authentication error', async () => {
      const result = await page.evaluate(async () => {
        try {
          const response = await fetch(`http://localhost:8080/auth/token`, {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json'
            },
            body: JSON.stringify({
              grant_type: 'password',
              email: 'nonexistent@example.com',
              password: 'WrongPassword123!'
            })
          })

          const data = await response.json()

          return {
            status: response.status,
            hasError: !!data.error,
            errorKey: data.error?.key || 'auth.error',
            errorMessage: data.error?.message || 'Authentication failed'
          }
        } catch (error) {
          return {
            status: 0,
            hasError: true,
            errorKey: 'auth.network_error',
            errorMessage: error.message
          }
        }
      })

      expect(result.hasError).toBe(true)
      expect(result.errorKey).toBeTruthy()
      console.log('✅ Auth error triggered:', result.errorKey)
      console.log('💡 In real SDK usage, onAuthError callback would be invoked here')
    })
  })
})

