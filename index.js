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

// Rascal-tuoteperheen esitystieto (nimi/URL/glyph per slug). Vain tässä mapissa
// olevat slugit näytetään. rascal-hq (Internal) on mukana, mutta se rajautuu
// pääsyllä: näkyy vain käyttäjille joiden orgilla on HQ-pääsy (henkilöstö),
// ei koskaan asiakkaille.
export const RASCAL_PRODUCTS = {
  'rascal-ai': { name: 'Rascal AI', url: 'https://app.rascalai.fi/', glyph: 'AI' },
  'rascal-crm': { name: 'Rascal CRM', url: 'https://crm.rascalai.fi/', glyph: 'CR' },
  'rascal-pages': { name: 'Rascal Pages', url: 'https://app.rascalpages.fi/', glyph: 'PA' },
  'rascal-hq': { name: 'Internal', url: 'https://internal.rascalai.fi/', glyph: 'IN' },
}

/**
 * Hakee kirjautuneen käyttäjän tuotteet app-switcheriä varten. Palauttaa VAIN
 * ne tuotteet joihin on pääsy (public.organization_products.is_enabled käyttäjän
 * orgille). rascal-hq näkyy siis vain henkilöstölle.
 *
 * @param {object} supabase  IDENTITEETTI-projektin @supabase/supabase-js -instanssi
 *   (sama projekti jossa org_members/products/organization_products ovat — CRM:llä
 *   tämä on createAuthClient, ei data-client).
 * @returns {Promise<Array<{slug,name,url,glyph}>>} pääsyssä olevat tuotteet
 */
export async function fetchProducts(supabase) {
  const {
    data: { user },
  } = await supabase.auth.getUser()
  if (!user) return []

  const [membersRes, catalogRes] = await Promise.all([
    supabase.from('org_members').select('org_id').eq('auth_user_id', user.id).eq('active', true),
    supabase.from('products').select('id, slug').eq('is_active', true),
  ])
  if (membersRes.error || catalogRes.error) return []

  const orgIds = (membersRes.data ?? []).map((m) => m.org_id)
  if (!orgIds.length) return []

  const opRes = await supabase
    .from('organization_products')
    .select('product_id')
    .in('org_id', orgIds)
    .eq('is_enabled', true)
  if (opRes.error) return []

  const enabledIds = new Set((opRes.data ?? []).map((r) => r.product_id))
  const byId = new Map((catalogRes.data ?? []).map((p) => [p.id, p.slug]))
  const enabledSlugs = new Set(
    [...enabledIds].map((id) => byId.get(id)).filter(Boolean),
  )

  // Esitys-mapin järjestyksessä, vain pääsyssä olevat.
  return Object.keys(RASCAL_PRODUCTS)
    .filter((slug) => enabledSlugs.has(slug))
    .map((slug) => ({ slug, ...RASCAL_PRODUCTS[slug] }))
}

/**
 * Hakee kirjautuneen käyttäjän profiilin tilivalikkoa varten:
 * - henkilö: nimi + avatar (org_members) + email (auth.users)
 * - yritys: nimi + logo (public.users jossa id = org_id) — jaettu asset
 * - isOrgAdmin: onko käyttäjä org-tason owner/admin (voi vaihtaa yrityksen logon)
 *
 * Palauttaa null jos ei kirjautunut. supabase = identiteetti-projektin
 * instanssi (CRM: createAuthClient).
 *
 * @param {object} supabase
 * @returns {Promise<{name: string, email: string, avatarUrl: string|null,
 *   companyName: string, logoUrl: string|null, isOrgAdmin: boolean}|null>}
 */
export async function fetchProfile(supabase) {
  const {
    data: { user },
  } = await supabase.auth.getUser()
  if (!user) return null

  const { data: member } = await supabase
    .from('org_members')
    .select('name, avatar_url, org_id, role')
    .eq('auth_user_id', user.id)
    .eq('active', true)
    .limit(1)
    .maybeSingle()

  // Yrityksen tiedot: org = public.users -rivi jossa id = org_id (jaettu Rascal
  // AI:n kanssa). Logo = users.logo_url. Ei-fataali: jos rivi puuttuu, jätetään
  // tyhjäksi.
  let companyName = ''
  let logoUrl = null
  if (member?.org_id) {
    const { data: org } = await supabase
      .from('users')
      .select('company_name, logo_url')
      .eq('id', member.org_id)
      .limit(1)
      .maybeSingle()
    companyName = org?.company_name ?? ''
    logoUrl = org?.logo_url ?? null
  }

  return {
    name: member?.name ?? '',
    email: user.email ?? '',
    avatarUrl: member?.avatar_url ?? null,
    companyName,
    logoUrl,
    isOrgAdmin: member?.role === 'owner' || member?.role === 'admin',
  }
}
