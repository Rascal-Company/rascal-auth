# @rascal/auth

Jaettu OIDC-client Rascal-tuoteperheelle. Kirjautuminen kulkee keskitetysti
**Rascal ID:n** (`id.rascalai.fi`) kautta, joka toimii Supabasen OAuth 2.1
-serverin login-/consent-UI:na. Tämä paketti hoitaa tuotteen puolen standardin
**authorization code + PKCE** -flown: ei omaa salasana-UI:ta, ei client-secretiä.

Framework-agnostinen (Vite/React/Next/vanilla). Tarvitsee vain tuotteen
`@supabase/supabase-js`-instanssin ja rekisteröidyn `client_id`:n.

## Asennus

Julkinen GitHub-tarball (sama malli kuin `@rascal/theme`), resolvoituu
anonyymisti CI:ssä ja Vercelissä ilman avaimia:

```json
{
  "dependencies": {
    "@rascal/auth": "https://github.com/slemppa/rascal-auth/archive/refs/tags/v0.1.0.tar.gz"
  }
}
```

## Käyttö

```js
// src/lib/oidc.js
import { createRascalAuth } from '@rascal/auth'
import { supabase } from './supabase'

export const { startLogin, handleCallback, logout } = createRascalAuth({
  supabaseUrl: import.meta.env.VITE_SUPABASE_URL,
  anonKey: import.meta.env.VITE_SUPABASE_ANON_KEY,
  clientId: import.meta.env.VITE_OAUTH_CLIENT_ID,
  supabase,
})
```

```js
// Login: ohjaa Rascal ID:hen
await startLogin()

// /auth/callback: vaihda koodi sessioksi
const { ok, error } = await handleCallback()
if (ok) {
  // sessio asetettu → jatka appiin
}

// Logout: täysi uloskirjautuminen (local signOut + Rascal ID:n logout).
// HUOM: älä tee tämän jälkeen setState({user:null}) tms. joka laukaisisi
// login-sivun auto-redirectin — navigoimme kuitenkin full-page pois.
await logout()
```

> **SSR-huomio (Next.js):** `logout()` on client-side (window.location). Jos
> tuotteen logout on server action, tee siellä oma `redirect('${idBaseUrl}/logout')`
> paikallisen signOutin jälkeen (ks. rascal-crm).

## Uuden tuotteen kytkentä (tarkistuslista)

1. Rekisteröi tuote OAuth-clientiksi Supabasessa (Auth → OAuth Server):
   **Public Client**, redirect-URI `https://<tuote>/auth/callback` (+ localhost
   dev), scope `email profile`.
2. Aseta `VITE_OAUTH_CLIENT_ID` (ja samat `VITE_SUPABASE_*`-arvot kuin muilla).
3. Lisää tämä paketti, luo `src/lib/oidc.*` yllä olevalla `createRascalAuth`-
   kutsulla.
4. Lisää `/auth/callback`-reitti joka kutsuu `handleCallback()`.
5. Korvaa login-UI `startLogin()`-ohjauksella.

Consent-näyttöä, login-lomaketta tai MFA:ta **ei tehdä per tuote** — ne elävät
Rascal ID:ssä.

## Julkaisu (token-/logiikkamuutos)

1. Muokkaa `index.js` / `index.d.ts`, commit.
2. Tagaa uusi release: `git tag v0.2.0 && git push --tags`.
3. Päivitä tarball-URL:n tagi kuluttavissa tuotteissa ja aja `npm install`.

## Huom

- `scope` on oletuksena `email profile`. `openid` (OIDC ID-token) vaatii
  Supabasessa asymmetriset JWT-avaimet (RS256) — ei käytössä oletuksena.
- Access token on tavallinen Supabase-JWT (RLS toimii). OAuth-refresh-tokenit
  uusitaan `/auth/v1/oauth/token`-endpointista; jos supabase-js:n auto-refresh
  ei riitä, lisää tuotekohtainen refresh myöhemmin.
