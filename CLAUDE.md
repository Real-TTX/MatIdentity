# CLAUDE.md

Guidance for working in this repository. Keep it in sync with the code: update it whenever architecture, persistence,
interfaces or major data flow change.

## What MatIdentity is

The **OpenID Connect server** of the Mat family (single sign-on): people sign in here once, the apps let them in. Optional for every app: an app that has
`MATIDENTITY_AUTHORITY` / `_CLIENT_ID` / `_CLIENT_SECRET` sends people here; without them it keeps its own sign-in. Apps that call each other get machine tokens
here (client credentials, scope `app:<id>`). The contract with the apps is MatDesign's [docs/PLATFORM.md](https://github.com/Real-TTX/MatDesign/blob/main/docs/PLATFORM.md);
MatIdentity is also the first app that implemented its `/api` (the MatApiDefinition); today it speaks contract 2 through MatPlatform and provides the capability
`identity.oidc`: a broker (Mattiverse) binds an app with `PUT /api/bindings/identity.oidc/<app>`, an administrator connects one by hand under Connections.

Stack (the same as Mattiverse): ASP.NET Core on **.NET 10**, C#, **Razor Pages** + TagHelper controls, EF Core + **SQLite**, **OpenIddict 7** (server + validation),
plain JavaScript (no build step), Docker-first, runs as the unprivileged user `app`. Web port **2300**.

The look and the controls are **MatUi**, the toolkit of [MatDesign](https://github.com/Real-TTX/MatDesign) (port 8060): the pages are built from its classes and follow its
rulebook. The accent is `#a21a50` (registered in MatDesign's `AppRegistry`; `#9d174d` failed AA in dark mode). The look is `airy` (`data-look` on `<html>` in every layout, MatDesign rule COLOR-12). Read [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) before changing the design.

## Build / run / test

- **Build:** `dotnet build MatIdentity.slnx` (note: `.slnx`). SDK 10 (see `global.json`). Expected: 0 warnings.
- **Tests:** `dotnet test`: xunit. `ClientRulesTests` (rules without the site), `MigrationLockTests` (a stale EF migration lock is removed at start),
  `WebUiTests` (the source of the pages: icons of the sprite, no inline style or script, tokens only in the stylesheet), and the whole site in memory (`IdentityFactory`, a `WebApplicationFactory` on its own temp data folder, Development, key `test-key-…`):
  `OidcFlowTests` (discovery, code + PKCE end to end with the real sign-in form, single sign-on, refresh and its reuse, sign-out with and without id_token_hint, machine tokens
  and audiences, wrong secret = 401), `PlatformApiTests` (the contract, access, configure, the client API, every page opens), `IdentityBindingTests` (the capability
  `identity.oidc`: the definition is valid, a binding is a client with every address, the back-channel at the internal address, the roles of the app's `/api`, a secret
  once and renewed, the list, removal only with the mark, the Connections area by hand), `MailTests`, `AccountMailTests`, `RegistrationTests`,
  `BackchannelLogoutTests`, `LockoutTests`, `AuditTests`, `ExportTests`, `PeopleAccessTests` (permissions and quotas in the tokens, the group names for an app that asks for them, a change tells the app and revokes the renewal,
  SCIM with the key and with the key of people.scim, the actions on a person, the page of a grant), `LoginRulesTests` (the e-mail address required and unique, a user name
  that is another person's address refused everywhere, Bob/bob, sign-in without user names, `login_hint`, accounts without an address), `MigrationUpgradeTests` (a database
  of before through the migrations; the copy before an update put back when a step fails or a process stopped in the middle), `EmailCodeTests` (the code by e-mail: off by default, limits, once, only for its address), `MfaTests` (`amr`/`acr`/`auth_time`, step-up with `acr_values=mfa`, `max_age`, a required second step for everybody, administrators, a
  group, an app, a security key without a PIN as the second step and never alone, with a real ES256 assertion), `PasskeyAddressTests` (no passkey button at `127.0.0.1`, the sentence on Security, the endpoints refuse; `localhost` and domains as ever; the script's rule equals the server's), `DeviceFlowTests` (the device flow, a loopback address on any
  port, `info.schmoldt.*`), `BrandingRulesTests` (the limits and types of a brand, where it comes from) and `BrandingTests`
  (a branded sign-in has no trace of MatIdentity, every other stays as it was, an unknown app gives no brand, the SVG with its policy, the API, only the manager brands, Forgot -> mail -> Reset stays branded, the account opened with ?brand is in its look and keeps it, without it MatIdentity's own). The site runs with `MATSMTP_*` and a public address; its mail and back-channel requests are recorded
  (`RecordingMailTransport`, `RecordingHttpHandler`), and the apps it reads roles from answer from `IdentityFactory.AppDefinitions` (`AppDefinitionHandler`): nothing leaves
  the test. The site tests share one collection (environment variables).
- **Run / test the app: always rebuild the container and redeploy the stack** (project rule): `./scripts/redeploy.ps1` (`-Fresh` wipes the volume and with it the token keys,
  `-Port` changes the host port). Dev stack: `docker-compose.dev.yml` (app + `sqlite-web` on 2309, subnet `10.253.24.0/24` because the PC has its Docker address pools used up).
  In `Development` the account `admin@example.com` / `Start12345` exists and `MAT_API_KEY` is `dev-key`.
- **Release stack:** `docker-compose.yml`, image `ghcr.io/real-ttx/matidentity`, one service and one volume: keep it that simple.
- **The volume and a non-root image:** the image has a placeholder file in `/data` so that Docker copies the folder's owner (`app`) into a new named volume; without it the
  volume is root's and the app cannot write. `sqlite-web` (root) starts only when MatIdentity is healthy, else it creates an empty database first.
- **Screenshots** (the `screenshots` skill): Playwright's own headless shell; demo apps through `PUT /api/v1/clients/<id>` with `X-Api-Key: dev-key`, demo people through
  the real form. Never real data in `docs/images`.
- **Updating the toolkit:** `./scripts/update-matui.ps1` copies the files from a running MatDesign (default http://localhost:8060) into `wwwroot/matui` (a copy, rule CODE-03:
  never edit them here).
- **New schema:** `dotnet ef migrations add <Name> --project src/MatIdentity.Core --startup-project src/MatIdentity.Web --output-dir Data/Migrations`.

## Map

```
src/MatIdentity.Core       domain, no web types
  Entities/ Data/            User (Subject = the claim sub; Email required and unique, Username optional without "@": UserIndexes, the indexes on lower(...)), UserSession, ActivityEntry, AccountToken (links in mails, hashed), ClientBranding (the look of an app's sign-in, its pictures); DbContext (+ OpenIddict's tables Oidc*), migrations; DatabaseService.MigrateAsync (a copy before an update, put back when it fails: docs/ARCHITECTURE.md "Updates of the schema")
  Auth/ Users/ Security/     sign-in and lockout, sessions in SQLite (ISessionEndListener, sid), TwoFactorService, EmailCodeService (a code by mail as the way out of the second step, setting AllowEmailCode), PasskeyService (passkeys and security keys), MfaPolicyService
                             (who has to use a second step: the setting, a group, an app), Totp, PBKDF2 hasher, secret protector; AccountRules (the e-mail address and the
                             user name, docs/ARCHITECTURE.md "E-mail and user name"); AccountTokenService + AccountMailService (reset, invitation, verification, registration), PasswordPolicy
  Mail/                      MailService (MatSMTP or own SMTP), MailKit transport, MailQueue, MailTemplates
  Access/                    PermissionService (who may sign in where, with which role, permissions and quotas; app roles, permissions, quotas; which apps an app may call; WatchAsync:
                             every change that can change what someone ends up with tells the apps, IAccessChangeListener), AccessModels (AccessDecision with Permissions, Quotas, Via, Groups (names, when AppPolicy.SendsGroups);
                             PermissionInfo, QuotaInfo, GrantValues, AccessKeys), GroupService (a change of members goes through WatchAsync)
  Clients/                   LoopbackApplicationManager (a loopback redirect on any port, RFC 8252), ClientModels (ClientInfo with AllowDevice, ClientRules with the native schemes info.schmoldt.*, ClientUpsert), ClientService (the apps over OpenIddict, their scopes app:<id>; UpsertAsync and
                             RemoveManagedAsync: the one way of /api/v1/clients and of the bindings of identity.oidc), TokenRevoker; BrandingModels (BrandInfo, BrandingInput, BrandingRules:
                             the limits and types of a brand) + BrandingService (docs/ARCHITECTURE.md "Branded sign-in")
  Activity/                  ActivityService (the activity list, 90 days)
  Configuration/             options, AppPaths, JsonConfigStore, SystemConfig(+Service: the settings and their rules), ConfigurationExport (JSON without secrets)
src/MatIdentity.Web        Razor Pages, controls, endpoints, Program.cs (OpenIddict, cookie, rate limits, forwarded headers)
  Infrastructure/            OidcEndpoints (authorize, token, userinfo, logout; the claims role, entitlements, mat_quotas, groups, amr, acr, auth_time; acr_values=mfa, max_age, the device_code grant),
                             MfaEnrolmentGuardMiddleware (a required second step is set up first), BackchannelLogout (logout tokens to the apps: when sessions end and when a
                             person's access in an app changes), ScimEndpoints + ScimPeople (SCIM 2.0 at /scim/v2: users, groups, grants; the key everything, the key of people.scim the people of one app), LocalUrl, SignInFlow (the end of every sign-in, the second step), PasskeyEndpoints (WebAuthn), PasskeyAddress (no passkeys at an IP address: the pages, the endpoints and matidentity.js share the rule and the sentence), TokenKeys, ApiAccess (X-Api-Key or token for app:matidentity),
                             IdentityBearerHandler (the scheme MatPlatform asks for a token: the same check), ClientApiEndpoints (/api/v1/clients with roles, permissions, quotas and branding; /api/v1/people/{subject}/actions),
                             SignInBranding (the brand of a sign-in: the app request in returnUrl (authorize/logout), ?brand, the cookie mid.brand; ContinueTo; X-Mat-Brand for the mails a broker triggers; AccountBrandAsync: the account with ?brand only), BrandingEndpoints (/branding/{clientId}/…), RateLimits, session validation, setup and password guards, health check
  MatPlatform/               a copy of MatDesign's MatPlatform 2.4.0 (tools/matplatform-copy.js; never edit here): AddMatPlatform/MapMatPlatform in Program.cs (/api, health, state, configure,
                             actions, /api/bindings, /api/connections, the form of <mat-connections />), MatSmtpSettings, MatFrameAncestors (MAT_FRAME_ANCESTORS)
  Platform/                  IdentityPlatform (MatIdentity's description: provides identity.oidc and people.scim, consumes mail.smtp; its values), IdentityBindings (IMatBindingHandler of identity.oidc:
                             a binding is a client, listed when it has a managedBy), AppRolesReader (the roles, permissions and quotas of an app's /api)
  Pages/                     Device (/connect/verify: "Connect a device", the device flow), Index (your apps, the state of your second step; for an administrator the figures, how many people have a second step, the last activity), Apps/ (Edit, Access, Grant: the role, permissions and quotas of one grant), Users/ (People), Groups/, Activity/, Connections/ (<mat-connections />), Settings/, Account/ (Login, TwoFactor,
                             NoAccess, Logout, Forgot, Reset, Verify, Register, Profile: general, password, devices; Security: authenticator app, recovery codes, passkeys), Setup, StatusCode (also the errors of the protocol), Error;
                             Shared/_SignIn (the layout of the sign-in pages: _Bare, or the whole page in the look of a branded app) + _AuthLogo + _BrandHead (the head of a branded page);
                             _BrandedAccount (Profile and Security opened with ?brand: the app's look, a bar with the way back, no menu)
  Support/ Controls/         Ui (icons, logo, app letters and hues), Navigation, Crumbs, Format, Authority, Toolkit; tag helpers (mat-field, icon, tab-bar), ListModels
  wwwroot/                   matui/ (the toolkit, a copy), css/matidentity.css (mi-* only), js/matidentity.js, img/ (logo, favicon, PWA icons), manifest
tests/MatIdentity.Tests     unit tests + the site in memory
```

## Conventions

**Code**
- Microsoft C# guidelines, file-scoped namespaces, `.editorconfig`. Few nested types; several business functions per class are fine.
- A secret is never written in plain text anywhere: not in the database (OpenIddict hashes it), not in a cookie or TempData (a new secret is shown on the page of the POST
  itself), not in the activity list or a log.
- No DbContext, no EF Core and no SQL in MatIdentity.Web (`WebUiTests` checks; only Program.cs registers the context): the pages and endpoints call the services of Core.
- Links in mails only from the public address (`Authority.PublicAsync`) when anybody can ask for them; mail anybody can trigger goes through `MailQueue`.
- Every new password goes through `PasswordPolicy`; every end of a session through `SessionService` (it tells the apps).
- The sign-in limit (20 attempts a minute per address) counts POSTs only; `MatIdentity__RateLimits__SignIn` changes it (the tests raise it).
- Whatever ends a person's access ends it everywhere: sessions here (`SessionService.InvalidateAllAsync`) **and** the refresh tokens of the apps (`TokenRevoker`).
- Whatever can change what a person ends up with in an app (a grant, the rules, roles, permissions or quotas of an app, the members of a group, the administrator flag) goes
  through `PermissionService.WatchAsync`, so the app hears it at once (a back-channel logout with the subject alone) and the person's refresh tokens for it are revoked.
  Never change `AppGrant`, `GroupMember` or the catalog of an app around it.
- The page and the API share their rules (`ClientRules`, `SystemConfigService`): never check a value only in one of them.
- `/api/v1/clients`: `managedBy` marks what a caller created; a caller deletes only what carries its own mark. The bindings of `identity.oidc` go the same way
  (`ClientService.UpsertAsync`, `RemoveManagedAsync`): never a second way to make or remove a client. `manual` (`ClientRules.ManagedByHand`) is an app connected by hand
  in the Connections area; only it may be without sign-in addresses (they are added under Apps).

**Database**
- JSON for configuration, SQLite for logic. Tables PascalCase and singular, key `Id` (64 bit), `CreateDate`, `CreateUserId`, `UpdateDate`, `UpdateUserId`, `UpdateState`
  (0 deleted, 1 created, 2 updated); security keys are a `Token` UUID. The exception are OpenIddict's tables (see docs/ARCHITECTURE.md).

**UI** (the rules are MatDesign's; where this list and the rulebook differ, the rulebook wins)
- Only toolkit classes (`mat-*`) plus `mi-*` in `wwwroot/css/matidentity.css` (tokens only). **No inline style, no inline script, no event-handler attribute** (`WebUiTests`).
- CRUD = a list (toolbar on top, table, `_Pager` directly under it, actions below) plus a page for create/edit; forms are `mat-form novalidate`, `_ValidationSummary`, `mat-field`,
  then Save, Back, (space) the dangerous action. Confirmations are `data-confirm`, dependent fields `data-show-if`.
- The logo (`img/logo.svg`): the flat accent tile with a keyhole whose top is a head, in an open ring with one dot. The PNGs are rendered from it with Edge (see the screenshots
  skill); change the SVG and render them again.
- Mobile matters: check 390 px for every new page; secondary table columns get `mat-hide-sm`.

**Git**
- Commit and push **under the user's name**, never add a Claude/Anthropic co-author trailer or "generated with" line.
- Branches: `main` = release, `dev` = development. Versions: release `<major>.<minor>.<build>-<date>`, development `nightly-<build>-<date>`, local `local-<date>`
  (`Directory.Build.props`, `.github/workflows/build.yml`).
