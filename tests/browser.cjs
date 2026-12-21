// Use a fresh Chrome context and a software authenticator for every run.
const { chromium } = require('playwright-core')
const assert = require('node:assert/strict')

const demo = process.env.COMPOSE_DEMO === '1'
const issuer = demo ? 'https://id.localhost:8443' : 'http://localhost:19411'
const app = demo ? 'https://elevator.localhost:8443' : 'http://localhost:19412'

async function login(browser, link) {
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
    const [callback] = await Promise.all([
      page.waitForResponse(r => r.url().startsWith(app + '/callback?')),
      click('Continue with passkey')
    ])
    assert.equal(callback.request().method(), 'GET')
    assert.equal(callback.status(), 303)
    await page.waitForURL(url => url.origin === app && url.pathname === '/' && url.searchParams.has('role'))
  }
  const adminStatus = async () =>
    (await page.request.get(issuer + '/api/admin/users')).status()
  await page.goto(link)
  await click('Sign in')
  await click('Stay signed in')
  await click('Add passkey')
  await page.waitForURL('**/settings/account')
  await page.goto(app)
  await verify()
  return {page, click, verify, adminStatus, cdp}
}

// Directory data is cached for five seconds. Server-rendered pages need a reload.
async function expectAccess(page, expected) {
  const status = page.locator('.identity strong')
  const deadline = Date.now() + 10000
  while (await status.textContent() !== expected && Date.now() < deadline) {
    await page.waitForTimeout(500)
    await page.reload()
  }
  assert.equal(await status.textContent(), expected)
}

async function test(browser) {
  const {page, click, verify, adminStatus} = await login(browser, process.env.TEST_LINK)
  await page.getByText('Request temporary access').waitFor()
  assert.equal(await adminStatus(), 403)
  const cookie = (await page.context().cookies()).find(c => c.name === '__Host-elevator')
  assert.ok(cookie.secure && cookie.httpOnly && cookie.sameSite === 'Lax')
  const invalid = await page.request.get(app + '/callback?state=invalid&code=invalid')
  assert.equal(invalid.status(), 403)
  const removed = await page.request.post(app + '/callback')
  assert.equal(removed.status(), 405)
  await page.goto(app + '/?role=pocket-id-admin&action=request&minutes=5&reason=test')
  await page.getByText('Request temporary access').waitFor()
  assert.equal(await adminStatus(), 403)
  const forged = await page.request.post(app + '/', {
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
    await expectAccess(page, 'administrator')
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

chromium.launch({channel: 'chrome', args: demo ? ['--ignore-certificate-errors-spki-list=' + process.env.DEMO_PINS] : []}).then(async browser => {
  try { await (process.env.REVIEW_LINK ? v2(browser) : test(browser)) } finally { await browser.close() }
})

async function v2(browser) {
  const daily = await login(browser, process.env.TEST_LINK)
  const prove = async user => user.click('Continue with separate passkey')
  async function enroll(user) {
    await user.click('Add passkey')
    await prove(user)
    await user.page.getByText('Separate passkeys').waitFor()
    await user.page.getByText('Separate passkeys').click()
    await user.page.locator('form').filter({hasText:'Passkey ·'}).waitFor()
  }
  await enroll(daily)
  const {page, click, adminStatus} = daily
  await page.locator('[name=reason]').fill('Quarterly maintenance')
  await click('Verify with separate passkey')
  await prove(daily)
  await page.getByText('Request submitted').waitFor()
  assert.equal(await adminStatus(), 403)
  const reviewer = await login(browser, process.env.REVIEW_LINK)
  await enroll(reviewer)
  await reviewer.page.locator('section').getByText('Quarterly maintenance', {exact:true}).waitFor()
  await reviewer.click('Approve')
  await prove(reviewer)
  await reviewer.page.getByText(/Approved · 1 of 1/).waitFor()
  assert.equal(await adminStatus(), 403)
  await page.reload()
  await click('Activate')
  await prove(daily)
  await page.getByText(/Grant active until/).waitFor()
  assert.equal(await adminStatus(), 200)
  const draft = require('node:child_process').execFileSync('cargo',
    ['run','--locked','--quiet','--bin','elevate','--','--print-url','--role','library','3h','Library & archives'],
    {encoding:'utf8', env:{...process.env,ELEVATOR_URL:'https://example.org'}}).trim()
  await page.goto(draft.replace('https://example.org','http://localhost:19412'))
  await page.getByText(/Review the prefilled/).waitFor()
  assert.equal(await page.locator('[name=minutes]').inputValue(), '180')
  assert.equal(await page.locator('[name=reason]').inputValue(), 'Library & archives')
  await click('Verify with separate passkey')
  await prove(daily)
  await page.getByText(/Grant active until/).waitFor()
  await expectAccess(page, 'librarians · Member')
  await click('End now')
  await expectAccess(page, 'librarians · Not a member')
  assert.equal(await adminStatus(), 200)
  await page.getByRole('link', {name:'Pocket ID Admin'}).click()
  await click('End now')
  await page.getByText('Request temporary access').waitFor()
  assert.equal(await adminStatus(), 403)
  await page.getByText('Separate passkeys').click()
  assert.equal(await page.getByRole('button', {name:'Remove'}).count(), 0)
  await click('Add security key')
  await prove(daily)
  await page.getByText('Register a passkey').waitFor()
  const {authenticatorId} = await daily.cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: {protocol:'ctap2', transport:'usb', hasResidentKey:true,
      hasUserVerification:true, isUserVerified:true, automaticPresenceSimulation:true}
  })
  await prove(daily)
  await page.getByText('Separate passkeys').click()
  const usb = page.locator('form').filter({hasText:'Security key ·'})
  await usb.waitFor()
  const {credentials} = await daily.cdp.send('WebAuthn.getCredentials', {authenticatorId})
  assert.equal(credentials.length, 1)
  await daily.cdp.send('WebAuthn.removeVirtualAuthenticator', {authenticatorId})
  await usb.getByRole('button', {name:'Remove'}).click()
  await prove(daily)
  await page.getByText('Separate passkeys').click()
  assert.equal(await page.getByRole('button', {name:'Remove'}).count(), 0)
  await page.getByText('Audit log').click()
  await page.getByText('Removed passkey', {exact:true}).waitFor()
  console.log('Separate passkeys, approval, activation, revocation and USB key lifecycle passed')
}
