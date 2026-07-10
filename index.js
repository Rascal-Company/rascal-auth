// @rascal/auth — jaettu OIDC-client Rascal-tuotteille.
//
// Rascal ID (id.rascalai.fi) toimii Supabasen OAuth 2.1 -serverin login-/consent-
// UI:na. Jokainen tuote (CRM, HQ, AI, Pages) on oma OAuth-clientinsä ja käyttää
// tätä pakettia standardiin authorization code + PKCE -flowhun. Framework-
// agnostinen: toimii Vite/React/Next/vanilla — tarvitsee vain product-kohtaisen
// supabase-js-instanssin ja client_id:n.
//
// Käyttö (per tuote):
//   import { createRascalAuth } from '@rascal/auth'
//   import { supabase } from './supabase'
//   export const { startLogin, handleCallback } = createRascalAuth({
//     supabaseUrl: import.meta.env.VITE_SUPABASE_URL,
//     anonKey: import.meta.env.VITE_SUPABASE_ANON_KEY,
//     clientId: import.meta.env.VITE_OAUTH_CLIENT_ID,
//     supabase,
//   })

function base64url(bytes) {
  let s = ''
  for (const b of bytes) s += String.fromCharCode(b)
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

function randomString(byteLength = 48) {
  const a = new Uint8Array(byteLength)
  crypto.getRandomValues(a)
  return base64url(a)
}

async function sha256(input) {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(input))
  return new Uint8Array(digest)
}

/**
 * Luo tuotekohtaisen OIDC-clientin Rascal ID:tä vasten.
 *
 * @param {object} config
 * @param {string} config.supabaseUrl  VITE_SUPABASE_URL (sama projekti kaikilla)
 * @param {string} config.anonKey      VITE_SUPABASE_ANON_KEY (apikey-header)
 * @param {string} config.clientId     tuotteen rekisteröity OAuth client_id
 * @param {object} config.supabase     tuotteen @supabase/supabase-js -instanssi
 * @param {string} [config.scope]      oletus 'email profile' (ei openid ilman
 *                                     asymmetrisiä JWT-avaimia)
 * @param {() => string} [config.redirectUri]  oletus origin + '/auth/callback'
 * @param {string} [config.storageKey] sessionStorage-avain PKCE-tilalle
 * @param {string} [config.idBaseUrl]  Rascal ID:n origin (oletus id.rascalai.fi)
 */
export function createRascalAuth(config) {
  const {
    supabaseUrl,
    anonKey,
    clientId,
    supabase,
    scope = 'email profile',
    storageKey = 'rascal-oidc',
    idBaseUrl = 'https://id.rascalai.fi',
  } = config

  const redirectUri =
    config.redirectUri || (() => `${window.location.origin}/auth/callback`)

  // Aloittaa kirjautumisen: luo PKCE-parametrit ja ohjaa Rascal ID:hen
  // (Supabasen authorize-endpoint).
  async function startLogin() {
    if (!clientId) throw new Error('@rascal/auth: clientId puuttuu')
    const codeVerifier = randomString(48)
    const state = randomString(24)
    const codeChallenge = base64url(await sha256(codeVerifier))
    sessionStorage.setItem(storageKey, JSON.stringify({ codeVerifier, state }))

    const params = new URLSearchParams({
      response_type: 'code',
      client_id: clientId,
      redirect_uri: redirectUri(),
      scope,
      code_challenge: codeChallenge,
      code_challenge_method: 'S256',
      state,
    })
    window.location.assign(`${supabaseUrl}/auth/v1/oauth/authorize?${params.toString()}`)
  }

  // Käsittelee /auth/callbackin: vaihtaa koodin tokeneiksi ja asettaa session
  // tuotteen supabase-instanssiin. Palauttaa { ok, error }.
  async function handleCallback(search) {
    const q = new URLSearchParams(
      search ?? (typeof window !== 'undefined' ? window.location.search : ''),
    )

    const oauthError = q.get('error')
    if (oauthError) {
      return { ok: false, error: q.get('error_description') || oauthError }
    }

    const code = q.get('code')
    const state = q.get('state')
    const raw = sessionStorage.getItem(storageKey)
    sessionStorage.removeItem(storageKey)

    if (!code || !raw) return { ok: false, error: 'missing_code' }

    let saved
    try {
      saved = JSON.parse(raw)
    } catch {
      return { ok: false, error: 'bad_state' }
    }
    if (!state || state !== saved.state) return { ok: false, error: 'state_mismatch' }

    const body = new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      client_id: clientId,
      redirect_uri: redirectUri(),
      code_verifier: saved.codeVerifier,
    })

    const res = await fetch(`${supabaseUrl}/auth/v1/oauth/token`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        apikey: anonKey,
      },
      body: body.toString(),
    })
    if (!res.ok) return { ok: false, error: `token_${res.status}` }

    const tokens = await res.json()
    if (!tokens.access_token || !tokens.refresh_token) {
      return { ok: false, error: 'no_tokens' }
    }

    const { error: sessionError } = await supabase.auth.setSession({
      access_token: tokens.access_token,
      refresh_token: tokens.refresh_token,
    })
    if (sessionError) return { ok: false, error: sessionError.message }

    return { ok: true }
  }

  // Täysi uloskirjautuminen: katkaisee tämän tuotteen session (local, ei
  // global-storm) ja ohjaa Rascal ID:n logout-reittiin, joka katkaisee myös
  // master-session. Full-page-navigointi → EI päivitä storea (välttää racen
  // login-sivun auto-redirectin kanssa: älä tee setState({user:null}) tämän
  // jälkeen, koska navigoimme kuitenkin pois).
  async function logout() {
    try {
      await supabase.auth.signOut({ scope: 'local' })
    } catch {
      // Ei estä uloskirjautumista jos paikallinen signOut epäonnistuu.
    }
    window.location.assign(`${idBaseUrl}/logout`)
  }

  return { startLogin, handleCallback, logout }
}
