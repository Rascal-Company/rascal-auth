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
