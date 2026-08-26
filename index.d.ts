import type { SupabaseClient } from '@supabase/supabase-js'

export interface RascalAuthConfig {
  /** VITE_SUPABASE_URL — sama Supabase-projekti kaikilla tuotteilla. */
  supabaseUrl: string
  /** VITE_SUPABASE_ANON_KEY — lähetetään apikey-headerissa token-vaihdossa. */
  anonKey: string
  /** Tuotteen rekisteröity OAuth client_id (public client, PKCE). */
  clientId: string
  /** Tuotteen @supabase/supabase-js -instanssi (setSession kutsutaan tähän). */
  supabase: SupabaseClient
  /** OAuth-scope. Oletus 'email profile' (ei openid ilman asymmetrisiä avaimia). */
  scope?: string
  /** Callbackin redirect_uri. Oletus origin + '/auth/callback'. */
  redirectUri?: () => string
  /** sessionStorage-avain PKCE-tilalle. Oletus 'rascal-oidc'. */
  storageKey?: string
  /** Rascal ID:n origin. Oletus 'https://id.rascalai.fi'. */
  idBaseUrl?: string
}

export interface RascalAuth {
  /** Ohjaa käyttäjän Rascal ID:hen kirjautumaan (PKCE authorize). */
  startLogin(): Promise<void>
  /** Vaihtaa callbackin koodin sessioksi. Palauttaa { ok, error }. */
  handleCallback(search?: string): Promise<{ ok: boolean; error?: string }>
  /** Täysi uloskirjautuminen: local signOut + ohjaus Rascal ID:n logout-reittiin. */
  logout(): Promise<void>
}

export function createRascalAuth(config: RascalAuthConfig): RascalAuth

export interface RascalProduct {
  slug: string
  name: string
  url: string
  glyph: string
}

/** Esitystieto (nimi/URL/glyph per slug). rascal-hq mukana, mutta pääsy-portitettu. */
export const RASCAL_PRODUCTS: Record<string, { name: string; url: string; glyph: string }>

/**
 * Palauttaa kirjautuneen käyttäjän tuotteet app-switcheriä varten — VAIN ne
 * joihin on pääsy (organization_products). rascal-hq näkyy vain henkilöstölle.
 * supabase = identiteetti-projektin instanssi (CRM: createAuthClient).
 */
export function fetchProducts(supabase: SupabaseClient): Promise<RascalProduct[]>

export interface RascalProfile {
  /** Henkilön nimi (org_members.name). */
  name: string
  /** Henkilön sähköposti (auth.users). */
  email: string
  /** Henkilön avatar (org_members.avatar_url). */
  avatarUrl: string | null
  /** Yrityksen nimi (public.users.company_name, org = users.id). */
  companyName: string
  /** Yrityksen logo (public.users.logo_url) — jaettu Rascal AI:n kanssa. */
  logoUrl: string | null
  /** Onko käyttäjä org-tason owner/admin (voi vaihtaa yrityksen logon). */
  isOrgAdmin: boolean
}

/**
 * Kirjautuneen käyttäjän profiili tilivalikkoa varten: henkilö (nimi/email/
 * avatar) + yritys (nimi/logo) + isOrgAdmin. supabase = identiteetti-projektin
 * instanssi (CRM: createAuthClient).
 */
export function fetchProfile(supabase: SupabaseClient): Promise<RascalProfile | null>

/** Asetukset uusimisen uudelleenohjaavalle fetch-käärölle. */
export interface RascalFetchConfig {
  /** VITE_SUPABASE_URL — sama projekti kaikilla tuotteilla. */
  supabaseUrl: string
  /** VITE_SUPABASE_ANON_KEY (apikey-header). */
  anonKey: string
  /**
   * Tuotteen oma OAuth client_id. GoTrue vaatii että se TÄSMÄÄ session
   * clientiin, joten yhtä jaettua id:tä ei voi käyttää. Tyhjä arvo poistaa
   * uudelleenohjauksen käytöstä (beta kirjautuu suoraan salasanalla).
   */
  clientId: string
  /** Ketjutettava fetch, esim. tuotteen oma retry-kääre. Oletus globaali. */
  fetch?: typeof fetch
}

/**
 * Fetch-kääre joka ohjaa supabase-js:n token-uusimisen legacy-endpointista
 * `/auth/v1/token` OAuth-endpointiin `/auth/v1/oauth/token` client_id:n kanssa,
 * ja yhdistää vastaukseen `user`-kentän jonka GoTrue jättää OAuth-vastauksesta
 * pois. Ilman tätä OAuth-kulussa mintattu sessio ei uusiudu lainkaan.
 *
 * Annetaan supabase-js:lle: `createClient(url, key, { global: { fetch } })`.
 */
export function createRascalFetch(config: RascalFetchConfig): typeof fetch
