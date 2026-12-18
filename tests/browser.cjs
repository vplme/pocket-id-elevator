// Use a fresh Chrome context and a software authenticator for every run.
const { chromium } = require('playwright-core')
const assert = require('node:assert/strict')

async function test(browser) {
  const page = await browser.newPage()
  page.setDefaultTimeout(8000)
  const cdp = await page.context().newCDPSession(page)
  await cdp.send('WebAuthn.enable')
  await cdp.send('WebAuthn.addVirtualAuthenticator', {options: {
    protocol: 'ctap2', transport: 'internal', hasResidentKey: true,
    hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true
  }})
  const click = name => page.getByRole('button', {name, exact: true}).click()
  const verify = async () => {
    await click('Continue with passkey')
    await page.waitForURL(url => url.pathname === '/callback', {timeout: 5000})
    await click('Continue')
  }
  const adminStatus = async () =>
    (await page.request.get('http://localhost:19411/api/admin/users')).status()
  await page.goto(process.env.TEST_LINK)
  await click('Sign in')
  await click('Stay signed in')
  await click('Add passkey')
  await page.waitForURL('**/settings/account')
  await page.goto('http://localhost:19412')
  await verify()
  await page.getByText('Request temporary access').waitFor()
  assert.equal(await adminStatus(), 403)
  const cookie = (await page.context().cookies()).find(c => c.name === '__Host-elevator')
  assert.ok(cookie.secure && cookie.httpOnly && cookie.sameSite === 'Strict')
  const forged = await page.request.post('http://localhost:19412/', {
    form: {action: 'panic', csrf: 'invalid'}
  })
  assert.equal(forged.status(), 403)
  await page.getByText('Effective policy').click()
  await page.getByText('Elevate (elevate-pocket-id-admin)').waitFor()
  assert.equal(await page.getByText('Permanent administrators').count(), 0)
  const elevate = async () => {
    await page.locator('[name=reason]').fill('Browser test')
    await click('Verify with Pocket ID →')
    await verify()
    await page.getByText(/Grant active until/).waitFor()
    await page.getByText('administrator', {exact: true}).waitFor()
    assert.equal(await adminStatus(), 200)
  }
  await elevate()
  await click('End now')
  await page.getByText('Request temporary access').waitFor()
  assert.equal(await adminStatus(), 403)
  await page.waitForTimeout(65000)
  await elevate()
  await page.getByText('Emergency sign-out').click()
  await click('Sign out everywhere')
  await page.getByText(/Sessions revoked/).waitFor()
  assert.equal(await adminStatus(), 401)
  console.log('Passkey login, step-up, promotion, End now and panic passed')
}

chromium.launch({channel: 'chrome'}).then(async browser => {
  try { await test(browser) } finally { await browser.close() }
})
