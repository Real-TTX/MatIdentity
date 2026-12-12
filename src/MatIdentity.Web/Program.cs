using System.Globalization;
using System.Net;
using System.Text.Json;
using MatIdentity.Core;
using MatIdentity.Core.Configuration;
using MatIdentity.Core.Data;
using MatIdentity.Core.Entities;
using MatIdentity.Web.Platform;
using MatPlatform;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.StaticFiles;
using Microsoft.EntityFrameworkCore;
using static OpenIddict.Abstractions.OpenIddictConstants;

// "docker HEALTHCHECK": the image has no curl, so the app checks itself and exits with 0 (healthy) or 1.
if (args.Contains("--healthcheck"))
{
    return await HealthCheck.RunAsync();
}

var builder = WebApplication.CreateBuilder(args);

// ---------------------------------------------------------------------------
// Configuration / options
// ---------------------------------------------------------------------------
builder.Services.Configure<MatIdentityOptions>(builder.Configuration.GetSection(MatIdentityOptions.SectionName));

// The key of the platform API has the same name in every app of the family (docs/PLATFORM.md): MAT_API_KEY.
var apiKey = builder.Configuration["MAT_API_KEY"];
builder.Services.PostConfigure<MatIdentityOptions>(options => options.ApiKey = string.IsNullOrWhiteSpace(options.ApiKey) ? apiKey : options.ApiKey);

// Resolve the data directory before the container is built (needed for keys + SQLite path).
// In Docker the Dockerfile sets MatIdentity__DataPath=/data; local runs fall back to App_Data.
var configuredDataPath = builder.Configuration[$"{MatIdentityOptions.SectionName}:DataPath"];
var dataPath = !string.IsNullOrWhiteSpace(configuredDataPath)
    ? configuredDataPath
    : Path.Combine(builder.Environment.ContentRootPath, "App_Data");

var appPaths = new AppPaths(dataPath);
appPaths.EnsureCreated();
builder.Services.AddSingleton(appPaths);
builder.Services.PostConfigure<MatIdentityOptions>(options => options.DataPath = dataPath);

// What OpenIddict needs at start: the issuer and the lifetime of an access token (settings of the UI; a change takes effect after a restart).
var startConfig = ReadSystemConfig(appPaths);
var issuer = !string.IsNullOrWhiteSpace(startConfig.Issuer) ? startConfig.Issuer : builder.Configuration[$"{MatIdentityOptions.SectionName}:Issuer"];
var tokenKeys = TokenKeys.LoadOrCreate(appPaths.TokenKeysPath);

// ---------------------------------------------------------------------------
// Infrastructure services
// ---------------------------------------------------------------------------

// Data Protection keys live on the mounted volume so cookies and protected secrets survive restarts.
builder.Services.AddDataProtection()
    .SetApplicationName("MatIdentity")
    .PersistKeysToFileSystem(new DirectoryInfo(appPaths.KeysPath));

builder.Services.AddDbContext<MatIdentityDbContext>(options =>
{
    options.UseSqlite(appPaths.SqliteConnectionString);
    options.UseOpenIddict<long>();
    // The steps of a migration that cannot run in a transaction (PRAGMA foreign_keys around a rebuild of a table) are covered by the copy that
    // DatabaseService.MigrateAsync writes before an update and puts back when it fails; the warning would only repeat that at every new start.
    options.ConfigureWarnings(w => w.Ignore(Microsoft.EntityFrameworkCore.Diagnostics.RelationalEventId.NonTransactionalMigrationOperationWarning));
});

builder.Services.AddHttpContextAccessor();
builder.Services.AddMemoryCache();
builder.Services.AddScoped<ICurrentUserAccessor, HttpCurrentUserAccessor>();
builder.Services.AddSingleton<SetupState>();
builder.Services.AddSingleton<MatIdentity.Web.Support.Toolkit>();
builder.Services.AddSingleton<ApiAccess>();
builder.Services.AddHttpClient();
builder.Services.AddScoped<AppRolesReader>();
// SCIM 2.0 at /scim/v2 (MatDesign docs/PLATFORM.md "SCIM at MatIdentity"): what a change of a person does.
builder.Services.AddScoped<ScimPeople>();
// Back-channel logout: when sessions end here, the apps with a back-channel address hear it (signed logout tokens, sent after the answer).
builder.Services.AddSingleton<BackchannelLogoutQueue>();
builder.Services.AddScoped<BackchannelLogout>();
builder.Services.AddScoped<MatIdentity.Core.Auth.ISessionEndListener>(sp => sp.GetRequiredService<BackchannelLogout>());
// The same tokens when the access, role, permissions or quotas of a person in an app change (MatDesign docs/PLATFORM.md "People, permissions and quotas").
builder.Services.AddScoped<MatIdentity.Core.Access.IAccessChangeListener>(sp => sp.GetRequiredService<BackchannelLogout>());
builder.Services.AddHostedService<BackchannelLogoutWorker>();
builder.Services.AddHttpClient(BackchannelLogoutWorker.HttpClientName);

// Mail through MatSMTP when Mattiverse sets MATSMTP_* (MatDesign docs/PLATFORM.md); then the own SMTP settings are fixed.
var matSmtp = MatPlatform.MatSmtpSettings.From(builder.Configuration);
builder.Services.AddSingleton(new MatIdentity.Core.Mail.MailRelay
{
    Target = matSmtp.IsConfigured
        ? new MatIdentity.Core.Mail.SmtpTarget(matSmtp.Host!, matSmtp.Port, matSmtp.Username, matSmtp.Password, matSmtp.FromAddress ?? "matidentity@localhost",
            matSmtp.UseTls ? MatIdentity.Core.Mail.MailTls.Tls : matSmtp.UseStartTls ? MatIdentity.Core.Mail.MailTls.StartTls : MatIdentity.Core.Mail.MailTls.None, Fixed: true)
        : null,
    Description = matSmtp.Describe("en"),
});

// The platform contract (MatDesign's MatPlatform, a copy in MatPlatform/): /api with its values (IdentityPlatform), the bindings of identity.oidc for a broker
// (/api/bindings: an OpenID Connect client per app, IdentityBindings), /api/connections and the Connections area. It also registers MAT_FRAME_ANCESTORS
// (the origins that may show MatIdentity in a frame, such as Mattiverse; without it nothing changes).
var platformSettings = builder.AddMatPlatform<IdentityPlatform>(o => IdentityPlatform.Describe(o, matSmtp), o =>
{
    o.DefaultLanguage = "en";
    // The settings are checked by MatIdentity itself, with the rules of its Settings page (SystemConfigService).
    o.CheckValues = false;
    o.DataDirectory = dataPath;
    o.ConnectionsAccess = http => Task.FromResult(http.User.IsAdmin());
    // MatIdentity speaks English: so does the Connections area of MatPlatform and its messages (2.2.0), whatever the browser asks for.
    o.UiLanguage = _ => "en";
    o.AnonymousPermitPerMinute = Math.Max(1, builder.Configuration.GetValue($"{MatIdentityOptions.SectionName}:RateLimits:Api", 240));
});
// The same key as /api/v1 (MatIdentity__ApiKey, else MAT_API_KEY), and tokens: MatIdentity is the identity itself, so a token it issued for its own API is checked by its own
// validation (IdentityBearerHandler, the scheme MatPlatform asks). The authority of /api is its public address ("" when it answers at the address of each request).
var ownApiKey = builder.Configuration[$"{MatIdentityOptions.SectionName}:ApiKey"];
builder.Services.AddSingleton(new MatPlatformSettings
{
    AppId = platformSettings.AppId,
    ApiKey = string.IsNullOrWhiteSpace(ownApiKey) ? platformSettings.ApiKey : ownApiKey.Trim(),
    Authority = string.IsNullOrWhiteSpace(issuer) ? string.Empty : issuer.Trim().TrimEnd('/'),
    ClientId = platformSettings.ClientId,
    AppPublicUrl = platformSettings.AppPublicUrl,
    AppInternalUrl = platformSettings.AppInternalUrl,
});
builder.Services.AddScoped<IMatBindingHandler, IdentityBindings>();
builder.Services.AddMatIdentityCore();
builder.Services.AddMatIdentityRateLimits(builder.Configuration);

// X-Forwarded-* only from a proxy that is known (an identity server must not let anyone choose the address it limits and logs):
// MatIdentity__TrustedProxies (addresses or networks, separated by commas), else loopback and the private networks a Docker proxy sits in.
builder.Services.Configure<ForwardedHeadersOptions>(options =>
{
    options.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto | ForwardedHeaders.XForwardedHost;
    options.KnownIPNetworks.Clear();
    options.KnownProxies.Clear();
    var trusted = builder.Configuration[$"{MatIdentityOptions.SectionName}:TrustedProxies"];
    var networks = string.IsNullOrWhiteSpace(trusted) ? ["127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"] : trusted.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
    foreach (var network in networks)
    {
        options.KnownIPNetworks.Add(System.Net.IPNetwork.Parse(network.Contains('/') ? network : network + (IPAddress.Parse(network).AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? "/128" : "/32")));
    }
});

// ---------------------------------------------------------------------------
// OpenID Connect: OpenIddict as the server, its own validation for the platform API
// ---------------------------------------------------------------------------
builder.Services.AddOpenIddict()
    .AddCore(options =>
    {
        options.UseEntityFrameworkCore().UseDbContext<MatIdentityDbContext>().ReplaceDefaultEntities<long>();
        // A native app on a loopback address may use any port (RFC 8252 7.3).
        options.ReplaceApplicationManager(typeof(MatIdentity.Core.Clients.LoopbackApplicationManager<>));
    })
    .AddServer(options =>
    {
        options.SetAuthorizationEndpointUris("connect/authorize")
            .SetTokenEndpointUris("connect/token")
            .SetUserInfoEndpointUris("connect/userinfo")
            .SetEndSessionEndpointUris("connect/logout")
            .SetIntrospectionEndpointUris("connect/introspect")
            .SetRevocationEndpointUris("connect/revoke")
            .SetDeviceAuthorizationEndpointUris("connect/device")
            .SetEndUserVerificationEndpointUris("connect/verify")
            .SetJsonWebKeySetEndpointUris(".well-known/jwks");

        options.AllowAuthorizationCodeFlow()
            .AllowRefreshTokenFlow()
            .AllowClientCredentialsFlow()
            .AllowDeviceAuthorizationFlow()
            .RequireProofKeyForCodeExchange();

        // The app scopes (app:<id>) are in the database; OpenIddict finds them there.
        options.RegisterScopes(Scopes.OpenId, Scopes.Profile, Scopes.Email, Scopes.Roles, Scopes.OfflineAccess);

        options.AddSigningKey(tokenKeys.Signing)
            .AddEncryptionKey(tokenKeys.Encryption);

        // The apps validate access tokens themselves with the published keys: signed, not encrypted.
        options.DisableAccessTokenEncryption();
        // Refresh tokens roll (each renewal gives a new one, OpenIddict's default). A used one that comes again after the leeway (an app renewing twice
        // in parallel) is a replay: OpenIddict then revokes every token of that sign-in.
        options.SetRefreshTokenReuseLeeway(TimeSpan.FromSeconds(Math.Clamp(builder.Configuration.GetValue($"{MatIdentityOptions.SectionName}:RefreshTokenReuseLeewaySeconds", 30), 0, 300)));
        options.SetAccessTokenLifetime(TimeSpan.FromMinutes(Math.Clamp(startConfig.AccessTokenMinutes, SystemConfigService.MinTokenMinutes, SystemConfigService.MaxTokenMinutes)));

        if (!string.IsNullOrWhiteSpace(issuer) && SystemConfigService.IsValidIssuer(issuer))
        {
            options.SetIssuer(new Uri(issuer.TrimEnd('/') + "/"));
        }

        // With a fixed public address the discovery document names it, also when an app reads it at the internal address.
        options.AddEventHandler(PublicEndpoints.Descriptor);

        options.UseAspNetCore()
            .EnableAuthorizationEndpointPassthrough()
            .EnableTokenEndpointPassthrough()
            .EnableUserInfoEndpointPassthrough()
            .EnableEndSessionEndpointPassthrough()
            // The page "Connect a device" (Pages/Device.cshtml at /connect/verify) answers the code the person typed in.
            .EnableEndUserVerificationEndpointPassthrough()
            .EnableStatusCodePagesIntegration()
            // The container speaks http; TLS ends at the reverse proxy in front of it.
            .DisableTransportSecurityRequirement();
    })
    .AddValidation(options =>
    {
        options.UseLocalServer();
        options.AddAudiences(MatIdentity.Core.Clients.ClientRules.SelfId);
        options.UseAspNetCore();
    });

// ---------------------------------------------------------------------------
// Authentication / authorization of the pages: a cookie that carries a session token (the session lives in SQLite)
// ---------------------------------------------------------------------------
builder.Services.AddAuthentication(AuthConstants.CookieScheme)
    .AddCookie(AuthConstants.CookieScheme, options =>
    {
        options.Cookie.Name = "matidentity.auth";
        options.Cookie.HttpOnly = true;
        // Lax: the cookie comes along when an app sends the person here (a top-level navigation), so single sign-on works.
        options.Cookie.SameSite = SameSiteMode.Lax;
        options.Cookie.SecurePolicy = CookieSecurePolicy.SameAsRequest;
        options.LoginPath = "/Account/Login";
        options.LogoutPath = "/Account/Logout";
        options.AccessDeniedPath = "/Account/AccessDenied";
        // The session in the database decides how long a sign-in lasts (SystemConfig.SessionLifetimeDays); the cookie only has to outlive it.
        options.ExpireTimeSpan = TimeSpan.FromDays(SystemConfigService.MaxSessionDays);
        options.SlidingExpiration = true;
        options.Events.OnValidatePrincipal = SessionValidation.ValidateAsync;
    })
    // Between the password and the second step: five minutes, then the password again.
    .AddCookie(SignInFlow.TwoFactorScheme, options =>
    {
        options.Cookie.Name = "matidentity.2fa";
        options.Cookie.HttpOnly = true;
        options.Cookie.SameSite = SameSiteMode.Lax;
        options.Cookie.SecurePolicy = CookieSecurePolicy.SameAsRequest;
        options.ExpireTimeSpan = TimeSpan.FromMinutes(5);
        options.SlidingExpiration = false;
    })
    // A token on the protected part of /api (MatPlatform): one MatIdentity issued for its own API.
    .AddScheme<AuthenticationSchemeOptions, IdentityBearerHandler>(MatApiAccess.BearerScheme, null);

builder.Services.AddAuthorization(options =>
{
    options.AddPolicy("AdminOnly", policy => policy.RequireRole(nameof(UserRole.Admin)));
    // Backstop: any endpoint without an explicit policy still requires an authenticated user.
    options.FallbackPolicy = new Microsoft.AspNetCore.Authorization.AuthorizationPolicyBuilder()
        .RequireAuthenticatedUser()
        .Build();
});

// ---------------------------------------------------------------------------
// Razor Pages (secure by default; open only what is needed before login)
// ---------------------------------------------------------------------------
builder.Services.AddRazorPages(options =>
{
    options.Conventions.AuthorizeFolder("/");
    options.Conventions.AllowAnonymousToPage("/Setup");
    options.Conventions.AllowAnonymousToPage("/Account/Login");
    options.Conventions.AllowAnonymousToPage("/Account/TwoFactor");
    options.Conventions.AllowAnonymousToPage("/Account/Forgot");
    options.Conventions.AllowAnonymousToPage("/Account/Reset");
    options.Conventions.AllowAnonymousToPage("/Account/Verify");
    options.Conventions.AllowAnonymousToPage("/Account/Register");
    options.Conventions.AllowAnonymousToPage("/Account/Logout");
    options.Conventions.AllowAnonymousToPage("/Account/AccessDenied");
    options.Conventions.AllowAnonymousToPage("/Error");
    options.Conventions.AllowAnonymousToPage("/StatusCode");

    foreach (var folder in new[] { "/Apps", "/Users", "/Groups", "/Activity", "/Settings", "/Connections" })
    {
        options.Conventions.AuthorizeFolder(folder, "AdminOnly");
    }
});

var app = builder.Build();

// ---------------------------------------------------------------------------
// HTTP pipeline
// ---------------------------------------------------------------------------
app.UseForwardedHeaders();

if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Error");
}

var staticContentTypes = new FileExtensionContentTypeProvider();
staticContentTypes.Mappings[".webmanifest"] = "application/manifest+json";
app.UseStaticFiles(new StaticFileOptions { ContentTypeProvider = staticContentTypes });
// A 404 or 403 (and an error of the OpenID Connect protocol) shows a page of the app with the original status code.
app.UseStatusCodePagesWithReExecute("/StatusCode/{0}");
app.UseRouting();
app.UseRateLimiter();
app.UseAuthentication();
// First run: redirect everything to /Setup until an administrator exists.
app.UseMiddleware<SetupGuardMiddleware>();
app.UseMiddleware<PasswordChangeGuardMiddleware>();
app.UseMiddleware<MfaEnrolmentGuardMiddleware>();
// The pages of a sign-in look like the app it is for, when that app has a brand (docs/ARCHITECTURE.md "Branded sign-in").
app.UseSignInBranding();
app.UseAuthorization();
app.MapRazorPages();

app.MapOidcEndpoints();
app.MapScimEndpoints();
app.MapMatPlatform();
app.MapClientApi();
app.MapThemeApi();
app.MapPasskeyEndpoints();
app.MapBrandingEndpoints();

// ---------------------------------------------------------------------------
// Database migration + first-run seed
// ---------------------------------------------------------------------------
await DbBootstrapper.InitializeAsync(app.Services, app.Logger);

app.Run();
return 0;

// The settings file as it is at start (the store is not built yet); a broken file means the defaults, the store keeps a copy of it later.
static SystemConfig ReadSystemConfig(AppPaths paths)
{
    var file = Path.Combine(paths.ConfigPath, SystemConfig.FileName + ".json");
    try
    {
        return File.Exists(file) ? JsonSerializer.Deserialize<SystemConfig>(File.ReadAllText(file), JsonConfigStore.JsonOptions) ?? new() : new();
    }
    catch (JsonException)
    {
        return new();
    }
}

/// <summary>The entry point, visible to the tests (WebApplicationFactory).</summary>
public partial class Program;
