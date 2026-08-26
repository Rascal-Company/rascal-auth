import { test, describe } from 'node:test'
import assert from 'node:assert/strict'

import { createRascalFetch } from '../index.js'

// Sessio joka on mintattu Rascal ID:n OAuth-kulussa kantaa GoTruessa
// `OAuthClientID`:tä, ja jokaisen uusimisen on tuotava täsmäävä client_id
// (internal/tokens/service.go). supabase-js uusii legacy-endpointissa
// /auth/v1/token, joka ei liitä clientiä lainkaan → 400 invalid_client →
// supabase-js tappaa session → käyttäjä ulos kesken työn.
//
// Tämä kääre siirtää uusimisen /auth/v1/oauth/token:iin. Se on tehtävä
// siirtokerroksella eikä ajastimessa, koska uusiminen laukeaa auth-js:ssä
// kuudesta eri polusta (getSession, setSession, refreshSession,
// _recoverAndRefresh ja kaksi ajastinpolkua).

const SUPABASE_URL = 'https://proj.supabase.co'
const ANON_KEY = 'anon-key'
const CLIENT_ID = 'bf47cf8d-b156-4e3d-b239-7fa4391dc22a'
const REFRESH_URL = `${SUPABASE_URL}/auth/v1/token?grant_type=refresh_token`

// GoTrue palauttaa OAuth-uusimisesta TASAN nämä neljä kenttää — user on
// jätetty tarkoituksella pois (oauthserver/handlers.go).
const OAUTH_TOKEN_RESPONSE = {
  access_token: 'new-access',
  token_type: 'bearer',
  expires_in: 3600,
  refresh_token: 'new-refresh',
}

const USER = { id: 'user-1', email: 'sami@mak8r.fi', aud: 'authenticated' }

/** Kerää kutsut ja vastaa reitin mukaan. */
function stubFetch(routes) {
  const calls = []
  const fetch = async (input, init = {}) => {
    const url = typeof input === 'string' ? input : input.url
    calls.push({ url, init })
    for (const [match, respond] of routes) {
      if (url.includes(match)) return respond(init)
    }
    throw new Error(`stubFetch: reitittämätön URL ${url}`)
  }
  fetch.calls = calls
  return fetch
}

const json = (body, status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })

const oauthRoutes = () => [
  ['/auth/v1/oauth/token', () => json(OAUTH_TOKEN_RESPONSE)],
  ['/auth/v1/user', () => json(USER)],
]

const refreshInit = (refreshToken = 'old-refresh') => ({
  method: 'POST',
  headers: { 'Content-Type': 'application/json', apikey: ANON_KEY },
  body: JSON.stringify({ refresh_token: refreshToken }),
})

describe('createRascalFetch — uusimisen uudelleenohjaus', () => {
  test('ohjaa refresh-kutsun OAuth-endpointiin', async () => {
    const upstream = stubFetch(oauthRoutes())
    const f = createRascalFetch({
      supabaseUrl: SUPABASE_URL,
      anonKey: ANON_KEY,
      clientId: CLIENT_ID,
      fetch: upstream,
    })

    await f(REFRESH_URL, refreshInit())

    const tokenCall = upstream.calls.find((c) => c.url.includes('/oauth/token'))
    assert.ok(tokenCall, 'kutsun pitää mennä /oauth/token:iin')
    assert.equal(tokenCall.init.method, 'POST')
  })

  test('lähettää form-enkoodattuna client_id:n kanssa', async () => {
    // auth-js lähettää JSONia; OAuth-endpoint vaatii x-www-form-urlencoded.
    const upstream = stubFetch(oauthRoutes())
    const f = createRascalFetch({
      supabaseUrl: SUPABASE_URL,
      anonKey: ANON_KEY,
      clientId: CLIENT_ID,
      fetch: upstream,
    })

    await f(REFRESH_URL, refreshInit('vanha-token'))

    const { init } = upstream.calls.find((c) => c.url.includes('/oauth/token'))
    const body = new URLSearchParams(init.body)
    assert.equal(body.get('grant_type'), 'refresh_token')
    assert.equal(body.get('refresh_token'), 'vanha-token')
    assert.equal(body.get('client_id'), CLIENT_ID)
    assert.match(
      String(init.headers['Content-Type'] || init.headers['content-type']),
      /x-www-form-urlencoded/,
    )
    assert.equal(init.headers.apikey, ANON_KEY)
  })

  test('yhdistää user-kentän vastaukseen', async () => {
    // GoTrue jättää userin pois OAuth-vastauksesta, mutta auth-js rakentaa
    // session suoraan rungosta → ilman tätä session.user olisi null.
    const upstream = stubFetch(oauthRoutes())
    const f = createRascalFetch({
      supabaseUrl: SUPABASE_URL,
      anonKey: ANON_KEY,
      clientId: CLIENT_ID,
      fetch: upstream,
    })

    const res = await f(REFRESH_URL, refreshInit())
    const body = await res.json()

    assert.equal(res.status, 200)
    assert.deepEqual(body.user, USER)
    assert.equal(body.access_token, 'new-access')
    assert.equal(body.refresh_token, 'new-refresh')
    assert.equal(body.expires_in, 3600)
  })

  test('hakee käyttäjän UUDELLA access tokenilla', async () => {
    const upstream = stubFetch(oauthRoutes())
    const f = createRascalFetch({
      supabaseUrl: SUPABASE_URL,
      anonKey: ANON_KEY,
      clientId: CLIENT_ID,
      fetch: upstream,
    })

    await f(REFRESH_URL, refreshInit())

    const userCall = upstream.calls.find((c) => c.url.includes('/auth/v1/user'))
    assert.ok(userCall, 'käyttäjä pitää hakea erikseen')
    const auth =
      userCall.init.headers.Authorization || userCall.init.headers.authorization
    assert.equal(auth, 'Bearer new-access')
  })
})

describe('createRascalFetch — mitä EI kosketa', () => {
  test('päästää muut kutsut läpi muuttamatta', async () => {
    const upstream = stubFetch([['/rest/v1/', () => json({ ok: true })]])
    const f = createRascalFetch({
      supabaseUrl: SUPABASE_URL,
      anonKey: ANON_KEY,
      clientId: CLIENT_ID,
      fetch: upstream,
    })

    const init = { method: 'GET', headers: { apikey: ANON_KEY } }
    await f(`${SUPABASE_URL}/rest/v1/users`, init)

    assert.equal(upstream.calls.length, 1)
    assert.equal(upstream.calls[0].url, `${SUPABASE_URL}/rest/v1/users`)
    assert.deepEqual(upstream.calls[0].init, init)
  })

  test('ei koske muihin grant_type-arvoihin', async () => {
    // Salasanakirjautuminen kulkee samassa endpointissa eri grantilla.
    const upstream = stubFetch([['grant_type=password', () => json({ ok: true })]])
    const f = createRascalFetch({
      supabaseUrl: SUPABASE_URL,
      anonKey: ANON_KEY,
      clientId: CLIENT_ID,
      fetch: upstream,
    })

    const url = `${SUPABASE_URL}/auth/v1/token?grant_type=password`
    await f(url, { method: 'POST', body: '{}' })

    assert.equal(upstream.calls[0].url, url)
  })

  test('ilman clientId:tä ei ohjata mihinkään — beta kirjautuu salasanalla', async () => {
    // Beta on standalone eikä sillä ole OAuth-clientiä. Jos uusiminen
    // ohjattaisiin siellä OAuth-endpointiin, toimiva kirjautuminen hajoaisi.
    const upstream = stubFetch([['grant_type=refresh_token', () => json({ ok: true })]])
    const f = createRascalFetch({
      supabaseUrl: SUPABASE_URL,
      anonKey: ANON_KEY,
      clientId: '',
      fetch: upstream,
    })

    await f(REFRESH_URL, refreshInit())

    assert.equal(upstream.calls.length, 1)
    assert.equal(upstream.calls[0].url, REFRESH_URL)
  })
})

describe('createRascalFetch — virhetilanteet', () => {
  test('palauttaa OAuth-endpointin virheen sellaisenaan', async () => {
    const upstream = stubFetch([
      [
        '/auth/v1/oauth/token',
        () => json({ error: 'invalid_grant', error_description: 'expired' }, 400),
      ],
    ])
    const f = createRascalFetch({
      supabaseUrl: SUPABASE_URL,
      anonKey: ANON_KEY,
      clientId: CLIENT_ID,
      fetch: upstream,
    })

    const res = await f(REFRESH_URL, refreshInit())

    assert.equal(res.status, 400)
    assert.equal((await res.json()).error, 'invalid_grant')
    assert.ok(
      !upstream.calls.some((c) => c.url.includes('/auth/v1/user')),
      'käyttäjää ei haeta jos uusiminen epäonnistui',
    )
  })

  test('epäonnistunut käyttäjähaku ei kaada uusimista', async () => {
    // Tokenit ovat jo kelvolliset; ilman useria auth-js rakentaa session
    // silti (hasSession vaatii vain access+refresh+expires_in).
    const upstream = stubFetch([
      ['/auth/v1/oauth/token', () => json(OAUTH_TOKEN_RESPONSE)],
      ['/auth/v1/user', () => json({ message: 'boom' }, 500)],
    ])
    const f = createRascalFetch({
      supabaseUrl: SUPABASE_URL,
      anonKey: ANON_KEY,
      clientId: CLIENT_ID,
      fetch: upstream,
    })

    const res = await f(REFRESH_URL, refreshInit())
    const body = await res.json()

    assert.equal(res.status, 200)
    assert.equal(body.access_token, 'new-access')
    assert.equal(body.user, undefined)
  })
})
