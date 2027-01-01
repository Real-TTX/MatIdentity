# Architecture

The decisions behind MatIdentity, and why.

## What it is

The OpenID Connect server of the Mat family and nothing else: who a person is, and proof of it for the apps. It does not know what a person may do
**inside** an app beyond the role `admin` / `user`; each app keeps its own users (for its foreign keys and its data), its own roles, and links a person by the
claim `sub` (docs/PLATFORM.md of MatDesign, "Sign-in with MatIdentity").

## OpenIddict does the protocol, MatIdentity decides

[OpenIddict](https://documentation.openiddict.com/) 7 validates every request (client, redirect address, PKCE, scopes, codes, tokens) and writes the
answers. The endpoints run in *passthrough* mode: `Infrastructure/OidcEndpoints.cs` is called after the checks and decides who is signed in
(`/connect/authorize`), what goes into a token (`/connect/token`), what the user info says, and ends the session (`/connect/logout`). An error of the
protocol becomes the page `StatusCode` with the error in words, because a request with a wrong redirect address must not be sent anywhere.

- **Flows:** authorization code with PKCE (required for every app), refresh tokens, client credentials. No implicit flow, no password flow.
- **No consent screen:** every app is the family's own (`ConsentTypes.Implicit`). An administrator decides which apps exist; that is the consent.
- **Single sign-on** is the cookie session of MatIdentity: `/connect/authorize` with a valid session answers at once. `prompt=login` shows the form anyway,
  `prompt=none` answers `login_required` instead of showing it.
- **The person is read again** at every token request (code and refresh): a disabled account, a new role or a new name take effect at the next renewal.

## Tokens and keys

- Access tokens are **signed, not encrypted** JWTs, so an app (a resource server) can check them with the public key at `/.well-known/jwks` without asking MatIdentity.
  Codes and refresh tokens are encrypted; only MatIdentity reads them.
- The keys are created on the first start and kept in `/data/token-keys` (`Infrastructure/TokenKeys.cs`): an RSA key (its key id is a hash of the public key) and a
  256-bit key for the encryption. Losing them signs every app out; whoever has them can make tokens for every app.
- The audience of a token is the app it is for. A person's access token is for the app that asked (`aud` = its client id). A machine asks for the scope
  `app:<id>` and gets the audience `<id>`. Every app has such a scope (`ClientService.EnsureAppScopeAsync`); an app that may call others gets the scopes of
  all apps, also of the ones added later. MatIdentity's own API is `app:matidentity`: it can change the apps and their secrets, so it is never part of
  "every app" and is given to an app by name only.
- Ending sign-ins: `TokenRevoker` revokes the refresh tokens of a person (disabled, deleted, new password, "sign out on other devices") or of everyone.
  Access tokens are short (30 minutes by default) and are not revoked.

## Data

The conventions of the family: JSON for configuration (`config/system.json`), SQLite for logic, tables in PascalCase and singular, the key `Id` as BIGINT,
audit columns and soft delete through `MatIdentityDbContext`, a `Token` UUID for a security key (`UserSession`). The person's `Subject` (the claim `sub`) is a UUID
of its own, never the `Id` and never the user name.

**The exception:** the four tables of OpenIddict (`OidcApplication`, `OidcAuthorization`, `OidcScope`, `OidcToken`) have the BIGINT key and PascalCase names,
but OpenIddict's columns and no soft delete: OpenIddict prunes its tokens itself, and a removed app must really be gone.

**Updates of the schema.** The migrations run at every start (`DatabaseService.MigrateAsync`). Not every step can run in a transaction: SQLite switches its foreign
keys off only outside one (`PRAGMA foreign_keys`), and EF Core needs them off to rebuild a table, such as `User` in `LoginEmailAndMfa` (the user name became
optional) – with them on, dropping the old table would delete every session, grant, membership, passkey and token by cascade. Such a migration commits in parts, and a
process stopped between them (Mattiverse restarts the stack during an update) would leave a database that no migration can bring forward. So before an update of a
database with data MatIdentity writes a copy next to it (`matidentity.db.before-update`, `VACUUM INTO`); when the migrations fail it puts the copy back and runs them
once more, also at the next start after a process was stopped; when they fail again the database is as before and the start fails with the name of the copy. After a
successful update the copy is removed. EF Core's warning about the step outside the transaction (`NonTransactionalMigrationOperationWarning`) is switched off in
`Program.cs` for that reason. `MigrationUpgradeTests` checks a database of before through the migrations, a step that fails once, one that keeps failing, and a process
stopped in the middle.

## The platform contract

MatIdentity speaks contract 2 of docs/PLATFORM.md (MatDesign) through the shared package **MatPlatform** (a copy in `src/MatIdentity.Web/MatPlatform/`, never edited
here): `AddMatPlatform` / `MapMatPlatform` in Program.cs serve `/api`, `/api/health`, `/api/state`, `/api/configure`, `/api/actions/{id}`, `/api/bindings`,
`/api/connections` and the form of the Connections area. `Platform/IdentityPlatform.cs` is MatIdentity's part: its description (tiles, settings, buttons; it provides
`identity.oidc` and consumes `mail.smtp`) and its values. The settings of `/api/configure` are checked by the same `SystemConfigService` as the Settings page
(`CheckValues` is off). Access: the same key as `/api/v1` (`MatIdentity__ApiKey`, else `MAT_API_KEY`), or a token MatIdentity issued for its own API (audience
`matidentity`): MatPlatform asks the scheme `MatIdentityBearer`, which is `IdentityBearerHandler` here (its own validation, the same check as `ApiAccess`).

**The capability `identity.oidc`.** A binding is an OpenID Connect client (`Platform/IdentityBindings.cs`, an `IMatBindingHandler`), made the one way every managed app
is made: `ClientService.UpsertAsync` (rules, roles, call targets, then the client; what is not given is kept) and `ClientService.RemoveManagedAsync` (only with the
caller's mark), which `/api/v1/clients` uses too. Client id = the consumer id (`-app` added below two characters); for every public address of the consumer
`<address><callback>` and `<address><signedOut>`; the back-channel logout at `<internalUrl><backchannel>` (none without an internal address or with an empty
`backchannel`); the roles from the consumer's `/api` (`AppRolesReader`, the internal address first; kept when it cannot be read); a secret only when the client is
new or renewed. A request without addresses (a new key from the Connections area) keeps the client's addresses. The values: the public address as the authority
(else the address the broker names), the provider's internal address, the client id and the secret. **Listed** are the clients with a mark (`managedBy`: bindings,
and `/api/v1` with a mark, Mattiverse's own client too); an app added under Apps has none, so it is no binding and a binding endpoint never removes it. *Since* is
when the app's rules were written first (`AppPolicy.CreateDate`), *last used* the last app sign-in or machine token of the activity list (90 days).
**By hand:** the Connections area (`/Connections`, `<mat-connections />`, administrators) makes a client from a name alone, marked `manual`
(`ClientRules.ManagedByHand`): it may be without sign-in addresses until an administrator adds them under Apps. The area is English like the rest of MatIdentity
(the UI culture is set for its page and its form).

## Security

- Passwords: PBKDF2-SHA256, 210,000 iterations, a dummy check for unknown names (no timing difference).
- Rate limits per address: the sign-in form (20/min), the token endpoint (120/min), the anonymous API (240/min).
- `X-Forwarded-*` only from known proxies (`MatIdentity__TrustedProxies`, else the private networks), so nobody picks the address that is limited and logged.
- The image runs as the unprivileged user `app` and needs no Docker socket.
- A secret is never stored in plain text (OpenIddict keeps a hash), shown once and never written to the activity list, a log or a cookie.

## Permissions

`Core/Access/PermissionService.cs` decides, for one person and one app, whether they may sign in and with which role; `/connect/authorize` asks it before
a code is made and `/connect/token` asks it again at every code and refresh, so taking an app away ends it at the next renewal of the token.

1. An administrator of MatIdentity may sign in to every app; without a grant of their own they get the first (most powerful) role of the app.
2. A person given the app directly or through a group may sign in. Role: their own grant, else the most powerful of their groups' grants, else the default (the last role).
3. An app opened to everyone lets every active person in with the default role.
4. Everyone else is sent to `/Account/NoAccess`, not back to the app (the app would only show an error of its own).

Per app, `RoleMode` says who decides the roles: `MatIdentity` (the claim `role` is the role of the app) or `App` (no claim `role`; the app gives rights
itself). The roles of an app are the field `roles` of its MatApiDefinition (read on request from `<address>/api`, and with every binding of `identity.oidc`),
sent through the client API, or written down; without any, `admin` and `user`. Machine tokens follow `AppPolicy.CallsAllApps` and `AppCallGrant`: `ClientService.SyncCallScopesAsync` writes
the allowed `app:<id>` scopes into the permissions of the OpenIddict application.

**Permissions and quotas** (MatDesign docs/ACCESS.md, PLATFORM.md "People, permissions and quotas"). An app names them in its MatApiDefinition next to its roles
(`permissions`: rights on top of a role, some of them coming with roles; `quotas`: numbers per person with a unit and maybe a period); MatIdentity reads them with the roles
(`AppRolesReader.ReadCatalogAsync`, kept in `AppPermission` and `AppQuota`). A grant (`AppGrant`) gives on top of its role a list of permissions and a JSON object of quotas
(`GrantValues`; `null` = no limit). What a person ends up with (`AccessDecision`): the permissions **add up** (the role's, their own grant's, every group's); a quota is
their own grant's value, else the **largest** of their groups' (no limit wins), else none, which means the app's own setting. With the role they go into the ID token, the
access token and the user info as `entitlements` (RFC 9068) and `mat_quotas`, each app only its own; with `RoleMode.App` none of the three. An app whose rules send groups (`AppPolicy.SendsGroups`, off by default) also gets
`groups`, the names of all the person's groups (`AccessDecision.Groups`, in the signature), with the scope `roles` and whoever decides the roles; a change of a group's
members or name then also reaches every such app (`GroupService.ClientsOfAsync`). The decision reads everything it
needs at once (`PermissionService.LoadAsync`, then `Decide` in memory), so a whole snapshot of who has what is cheap.

**A change reaches the app at once.** Every change that can change what someone ends up with goes through `PermissionService.WatchAsync`: a grant, the rules, the roles,
permissions or quotas of an app, the members of a group, a person's administrator flag or account. It takes a snapshot of the decisions (the signature of each) before and
after, and for every person and app that differ it revokes the person's refresh tokens for that app (`TokenRevoker.RevokeForSubjectAndClientAsync`) and tells
`IAccessChangeListener`: the web project's `BackchannelLogout` sends that app a logout token with the subject alone. The app ends the person's sessions, and the next request
signs them in again without a password, with the new claims. (OpenIddict keeps the type of a token as its URN, `urn:ietf:params:oauth:token-type:refresh_token`; the revoker
compares both forms.)

**SCIM 2.0** (RFC 7643, 7644) at `/scim/v2` (`Infrastructure/ScimEndpoints.cs`, the changes of a person in `ScimPeople`, the same as the pages of People): `Users` (id = the
subject), `Groups` (id = the number), `ServiceProviderConfig`, `Schemas`, `ResourceTypes`. Filters `attribute eq "value"` only, paging, `PATCH` add/replace/remove (also the
way Entra ID writes it: `"Replace"`, `"False"`), no bulk, no sorting, no ETags. The extension `urn:mat:scim:schemas:extension:access:1.0:User` / `:Group` carries the `grants`
(written as a whole) and, read only, `access` (what the person ends up with per app, with `via`) and `administrator`; the core `roles` and `entitlements` carry the same with the
app as `type`. MatIdentity's key (`X-Api-Key` or bearer) reads and writes everything (`X-Mat-Actor: <sub>` names the person who acted, for the activity list); the key of a
binding of **`people.scim`** (a key capability MatIdentity provides; MatPlatform's generic handler) only reads, and only the people who may use that app with their values
there. The last active administrator can be neither disabled, demoted nor deleted. What SCIM has no word for is `POST /api/v1/people/{subject}/actions/{action}`
(`invite`, `resetPassword`, `signOut`, `unlock`, `resetSecondStep`, `confirmEmail`: an administrator vouches for the address, so the apps get `email_verified: true`; SCIM shows it as `emails[].verified`), and `GET /api/v1/clients` answers each app with its role mode, *open to everyone*, roles,
permissions and quotas (what a shell draws its forms from).

## E-mail and user name

Every app of the family works with the e-mail address (Matthix.Apps docs/LOGIN.md), so MatIdentity makes it the account:

- **The e-mail address is required** for every new account (setup, seed, registration, People, SCIM, the API) and unique without regard to case: a check in
  `UserService.CheckAccountAsync` (the one rule of all ways, `AccountRules`) and an index on `lower(Email)` in the database (`Core/Data/UserIndexes.cs`; EF Core cannot
  describe it, so the migration `LoginEmailNormalize` makes it and every start makes it again, because a rebuild of the table by EF Core would drop it).
- **The user name is optional**, unique without regard to case (`Bob` and `bob` are one name, an index on `lower(Username)`) and **never contains an "@"**. That closes a
  takeover: before, a person could choose somebody else's address as their user name, and the sign-in and the password link of that address went to them. The sign-in
  field takes either: with an "@" it is an address, without one a user name (`AuthService.FindAsync`), so one is never taken for the other. The setting *Allow signing in
  with the username* (on by default) turns user names off; the field then says *E-mail*.
- SCIM: a `userName` with an "@" (the UPN of a directory) is the address, not a user name; one that differs from the `emails` sent with it is refused (400).
- An administrator marks an address as confirmed (*Mark as confirmed* on the person's page, or the action `confirmEmail` of the API), when they know it is the person's.
- `email`, `email_verified` go into the identity token **and the access token** (an API with a bearer token links people by them); `preferred_username` only when the
  person has a user name. `login_hint` of an app fills in the field.
- **Accounts from before:** the migration `LoginEmailNormalize` puts them right (a user name with "@" that is the person's own address goes; one of a person without an
  address becomes it, unconfirmed, unless somebody else has it; any other "@" becomes "_"; a second `bob` or a second address of the same spelling gets the id appended or is
  dropped). An account without an address gets the account page at its next sign-in (it adds one, with a link to confirm it) and is listed under People
  (*Without e-mail*).

## The second step

Who has an authenticator app (`TotpEnabled`), a security key or a passkey is asked for it after the password (`TwoFactorService.NeedsSecondStepAsync`).
Between the password and the second step there is no session, only a cookie of its own (`SignInFlow.TwoFactorScheme`, five minutes) that says whose password
was right; five wrong codes and the person starts again. `SignInFlow.CompleteAsync` ends every way of signing in the same way (session, cookie, activity).

- **TOTP** (`Core/Security/Totp.cs`, RFC 6238: HMAC-SHA1, 30 s, 6 digits, ±1 step, a step never twice). The secret is encrypted with Data Protection.
  Ten recovery codes (50 bits each), only their SHA-256 hashes are kept, each works once.
- **Passkeys** (`Infrastructure/PasskeyEndpoints.cs`, Fido2NetLib 4): discoverable credentials, user verification required, so a passkey alone is two factors
  and signs in without a user name and without a password; after a password it is the second step. The relying party is the host the browser sees, so a
  passkey belongs to the public address of MatIdentity: changing that address loses the passkeys. The options of a ceremony stay on the server (two minutes,
  used once). The browser side is `wwwroot/js/matidentity.js`.
  **In the window of MatOS** (a frame of an origin in `MAT_FRAME_ANCESTORS`) they work too: MatOS gives the frame `publickey-credentials-get`/`-create`, the browser marks
  the answer as `crossOrigin` with the page around it (`topOrigin`), and only those origins are accepted there; the passkey itself still has to be used at MatIdentity's
  own origin (`PasskeyFrames`). Without the variable an answer from a frame is refused.
  Browsers bind passkeys and security keys to a **name** (a domain, `localhost`), never to an IP address (a MatOS without a domain opens MatIdentity at `127.0.0.1`).
  There (`PasskeyAddress`, and the same check in the script) no page offers one, the page Security says why in a sentence and keeps the authenticator app, keys made at a
  name can still be removed, the second step asks for a recovery code instead of the key, and `/api/passkeys/*` answers 400 with that sentence.
- **Security keys** (`Passkey.IsSecurityKey`): the second step only. Not resident (no place on the key), user verification *preferred*, so a FIDO U2F key or one without a
  PIN works; as the second step the assertion asks for user verification *preferred* too. A security key never signs in alone, also when the key keeps it like a passkey.
- **Recovery codes** for any second step: they come with the first one of any kind (the authenticator app, a key) and can be made new while one is left; without any
  second step they go.
- **Required** (`MfaPolicyService`): the setting *Second step required* (off / for administrators / for everyone), a group (*Members have to use a second step*) and an app
  (*This app requires a second step*, `requireMfa` in the API; the same as an app that sends `acr_values=mfa`). Who has to and has none is sent to the security page
  (`MfaEnrolmentGuardMiddleware` for MatIdentity's pages, `/connect/authorize` and `/connect/verify` for an app) and goes on once one is set up; setting up the first one
  counts as the second step of the sign-in the person is in. Who has one but signed in without it (a session from before) is asked for it (step-up: the second step after
  the sign-in, `SignInFlow.BeginSecondStepAsync` with the methods so far). The last second step of a person who has to cannot be removed.
- **How a sign-in went** (`SignInFlow.Amr`, RFC 8176) is kept in the cookie and goes into both tokens: `amr` (`pwd`, `otp` for a code of the app or a recovery code, `hwk`
  for a key, `user` for a passkey with verification, `mfa` for two factors), `acr` (`mfa` or `pwd`) and `auth_time`. A renewal keeps them. `max_age` of an app: an older
  sign-in (or one whose time is unknown) signs in again (`max_age=0` like `prompt=login`).
- **A code by e-mail** (`EmailCodeService`, the setting *Code by e-mail*, `allowEmailCode`, **off by default**): the way out when the phone or the key is not at hand.
  Offered on the page of the second step to a person who has a second step and a confirmed address, with mail; six random digits, only a salted SHA-256 hash kept
  (`AccountToken` of the purpose `SignInCode`), ten minutes, once, only for the address it went to; a new one ends the old; at most one a minute and five an hour per
  person, on top of the sign-in limit of the page. Wrong codes count like the other wrong codes (five end the attempt, ten in a row lock the account). The mail goes
  through `MailQueue`; the activity list notes *Sign-in code sent by mail*, the sign-in *with a code by e-mail*, `amr` `otp`. Why off by default: with it the mailbox
  alone opens an account (a new password by mail, then the code by mail), so it is a choice of the administrator.
- **OATH hardware tokens (not built, a sketch).** Tokens with a fixed secret (TOTP or HOTP, such as a Feitian/Token2 card or a YubiKey in OATH mode) come with a seed file
  from the vendor (PSKC, RFC 6030, often encrypted with a pre-shared key; or a CSV of serial number and Base32 secret). An import would read the file on a page of the
  administrator (*People > Hardware tokens*), keep each secret encrypted like `TotpSecret` in a table `HardwareToken` (serial, algorithm SHA-1/256, digits 6/8,
  period or counter, the last step or counter, `UserId` once assigned) and let an administrator assign a token to a person; `TwoFactorService.VerifyAsync` would then
  also check that person's tokens (HOTP with a look-ahead window of, say, ten and a resync with two codes in a row). Open: which formats the owner's tokens come in,
  whether the seed file is encrypted, and whether a person may assign a token to themselves with its serial and a code.
- An administrator resets the second step of a person (authenticator off, keys and passkeys removed, recovery codes gone) when a device is lost.

## Devices and native apps

- **Device flow** (RFC 8628, `/connect/device`, an app with *People sign in on a device with a code*, `allowDevice` in the API): the device shows a code and the address
  `/connect/verify`; the page *Connect a device* (`Pages/Device.cshtml` at that address, OpenIddict's passthrough) asks the person to sign in, shows which app asks and
  connects it. The same rules as a sign-in in the browser (who may use the app, a required second step). The device then gets its tokens with the grant `device_code`.
- **Native redirects** (RFC 8252): a loopback address (`http://127.0.0.1/signin`, `[::1]`, `localhost`) is registered without a port and works with any port
  (`LoopbackApplicationManager`, `ClientRules.LoopbackMatches`: same host, path and query); the private schemes of the family (`info.schmoldt.<app>:/…`) are allowed as
  sign-in addresses. A home page and a back-channel address stay http(s).

## Mail and the links in it

`Core/Mail/MailService` sends through **MatSMTP** when the environment names it (`MATSMTP_*`, read by MatPlatform's `MatSmtpSettings`, a copy in
`src/MatIdentity.Web/MatPlatform/`, never edited here) and the own SMTP settings are then fixed (page and `/api/configure`); else through the SMTP server of
the settings (its password encrypted with Data Protection); else there is no mail and every feature that needs it is hidden. Mail that anybody can trigger
goes out after the answer (`MailQueue`), so an existing account does not answer slower than an unknown one.

`AccountToken` is the key behind a link: 256 random bits, only its SHA-256 hash stored, used once, a new one replaces the old. Purposes: password reset
(30 minutes, at most three an hour per account), invitation (7 days), e-mail verification (48 hours; it confirms only the address it was sent to, a new
address is unconfirmed again). "Forgot your password?" and self-registration are offered only with a **public address**: their links never use the `Host`
of a request (reset poisoning). A password set by link ends every other sign-in and counts as confirming the address. Self-registration (off by default)
makes a disabled account that works after the confirmation; unconfirmed ones are removed after 7 days.

## Branded sign-in

A broker can give the sign-in of an app it manages a look of its own, so that a person signs in **to that app** and never sees MatIdentity (MatOS: "Sign in to MatOS",
its logo, its accent; the apps it installs keep MatIdentity's own sign-in, "Sign in once, for all your apps"). The sign-in itself still happens here, so its session lets
every other app in without a password: single sign-on stays.

- **Where it is set.** `PUT /api/v1/clients/{id}` with `branding` (missing keeps it, `null` removes it):
  `{ name, accent: "#rrggbb"?, hideIdentity, logo: { contentType: "image/svg+xml"|"image/png", data: Base64 }?, background: { contentType: "image/jpeg"|"image/png"|"image/webp", data: Base64 }? }`.
  The name, accent and `hideIdentity` are set as a whole; a picture that is missing is kept, `null` removes it. Logo at most 256 KiB, background 2 MiB; the bytes must be of
  the type they claim (`BrandingRules`); anything wrong is a 400 with `errors["branding.*"]` and nothing is saved. Only the one who manages the app brands it: the request's
  `managedBy` must be the app's mark (none for an app an administrator made), else 409. `GET` answers `branding` without the pictures:
  `{ name, accent, hideIdentity, hasLogo, hasBackground, logoContentType, backgroundContentType, logoUrl, backgroundUrl }` (absolute, with `?v=`), or null. Removing the app
  removes its look. The table is `ClientBranding` (`Core/Clients/BrandingService`); the pictures live in it, never on disk.
- **Served from here.** `/branding/{clientId}/logo`, `/background`, `/icon.svg` (the first letters of the name on the accent: the logo and the tab's icon of a brand without a
  logo) and `/theme.css` (the accent as `--mat-app-accent` of `[data-app="brand"]`, the background as `--mi-brand-image`; without one `matidentity.css` lays a calm gradient from
  the accent). Each with an ETag (304), a year of caching with the current `?v=`, an hour without, `X-Content-Type-Options: nosniff`; the pictures with
  `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; sandbox`: an SVG is only ever shown through `<img>`, and opened by itself it runs nothing.
- **Which pages.** Login, Forgot, Reset, TwoFactor, Register, Verify, NoAccess, AccessDenied, ChangePassword (the forced change of a password during a branded
  sign-in), the sign-out question (Logout) and the error pages (`StatusCode/*`, `Error`) use the layout `_SignIn`: `_Bare` as before, unless `SignInBranding` finds a
  brand; then the whole document is the app's (title "Sign in · MatOS", its icon, no manifest, `data-app="brand"`, its theme.css) and `_AuthLogo` shows its logo. With
  `hideIdentity` no word, logo, footer, version or link of MatIdentity is on those pages (a link home goes to the app's `homeUrl`, or is left out); without it the sign-in says
  "With your MatIdentity account".
- **Where the brand comes from** (`Infrastructure/SignInBranding`, first match wins): the `client_id` of the app's request in the `returnUrl` (a local
  `/connect/authorize` or `/connect/logout`; query or form; an app without a brand ends the brand), the OpenID Connect request an error page answers, `?brand=<clientId>`
  (the links of the mails), `?app=` of NoAccess, else the cookie `mid.brand` (the client id, 30 minutes, HttpOnly, SameSite=Lax),
  which the pages set whenever a request names a brand. A brand is looked up only for the id of a registered app. The app's request always wins over `?brand`: a page never
  shows one app's brand while it signs the person in to another. A middleware works it out at the start of those pages, so
  the cookie is set before the answer begins.
- **Through the flow.** Forgot -> the mail -> Reset -> the sign-in stays branded: the links of the reset and verification mails carry `&brand=<clientId>`, and with
  `hideIdentity` the mails speak of the app ("MatOS: set a new password"). A sign-in that has no request of an app to go back to (after a new password) ends at the app's
  `homeUrl` instead of MatIdentity's home page (`SignInBranding.ContinueTo`, also after the second step and a passkey); the app then starts its sign-in and finds the session.
- **Mails a broker triggers.** The invitation and the new password a broker asks for (`POST /api/v1/people/{subject}/actions/invite|resetPassword`, SCIM
  `POST /scim/v2/Users` without a password) take the brand the header `X-Mat-Brand: <clientId>` names (a registered app with a brand, else ignored): the mail speaks of
  the app when it hides MatIdentity and its link carries `&brand=`. MatOS sends its own client id.
- **The forced password change.** `PasswordChangeGuardMiddleware` sends a person who must change their password to `/Account/ChangePassword`: with a brand a step of the
  sign-in in its look, without one it hands over to the password tab of the account, as before.
- **The account from a link of the app.** `/Account/Profile` and `/Account/Security` take a brand only when the link names it (`?brand=<clientId>`,
  `SignInBranding.AccountBrandAsync`), never from the cookie of a sign-in: MatOS links its person's sign-in password and second step there
  (`/Account/Security?brand=<its client id>`, in a new tab: the person sees the address of the page). Then the layout is
  `_BrandedAccount`: the app's head (`_BrandHead`, shared with `_SignIn`), a bar with its name and *Back to <app>* (its `homeUrl`), the page on the calm gradient of its
  accent (no picture: the title stands on it) with the tabs of the account and without MatIdentity's menu; every tab, link, form and redirect keeps `brand`. With
  `hideIdentity` the page says the app asks for the code, and the authenticator app shows the app's name as the issuer. Without `brand` (or with the id of an app
  without a look) the same addresses are MatIdentity's own account, as before.
- **Not branded:** Setup, invitations sent by an administrator in the UI, MatIdentity's own account (no `?brand`).

## Sign-out reaches the apps

OpenID Connect Back-Channel Logout 1.0. The ID token carries `sid`, the public id of the session (`SessionIds.Of`: a hash of the session token, never the
token). A session remembers the apps it signed in to (`UserSession.ClientIds`). Whenever sessions end, `SessionService` tells its `ISessionEndListener`;
the web project's `BackchannelLogout` sends every app with a sign-out address (`BackchannelLogoutUri`) a logout token (JWT `logout+jwt`, signed with the key
of the ID tokens, `iss`, `aud`, `sub`, `sid`, `events`, `jti`, two minutes) after the answer; a person out everywhere (disabled, new password set by an
administrator, signed out by one) is announced to every such app with `sub` alone. A change of what a person is given in an app (see "Permissions") is announced to that
app the same way. Front-channel logout is not offered: its iframes need third-party
cookies. A `GET /connect/logout` without the person's `id_token_hint` asks first (a link from another site must not sign anyone out).

## Brute force

Per address: the rate limits. Per account: ten wrong passwords or second-step codes in a row lock the password sign-in for 15 minutes; the answer stays
"Incorrect username or password", so a right password does not show through. The count resets only after a complete sign-in. A passkey alone still signs in.
