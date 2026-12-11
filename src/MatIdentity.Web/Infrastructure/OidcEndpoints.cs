using System.Collections.Immutable;
using System.Security.Claims;
using MatIdentity.Core.Access;
using MatIdentity.Core.Activity;
using MatIdentity.Core.Auth;
using MatIdentity.Core.Entities;
using MatIdentity.Core.Users;
using Microsoft.AspNetCore;
using Microsoft.AspNetCore.Authentication;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Abstractions;
using OpenIddict.Server.AspNetCore;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace MatIdentity.Web.Infrastructure;

/// <summary>
/// The parts of OpenID Connect that need a decision of MatIdentity (OpenIddict checks the protocol, these handlers say who is signed in and
/// what goes into the tokens): <c>/connect/authorize</c> (single sign-on: a person with a session here goes straight back to the app),
/// <c>/connect/token</c> (codes, refresh tokens, machine tokens), <c>/connect/userinfo</c> and <c>/connect/logout</c>.
/// </summary>
public static class OidcEndpoints
{
    /// <summary>The claim <c>sid</c> (OpenID Connect Front-/Back-Channel Logout): the public id of the session at MatIdentity.</summary>
    public const string SessionIdClaim = "sid";

    /// <summary>The permissions of the person in the app (RFC 9068 2.2.3.1; MatDesign docs/PLATFORM.md "People, permissions and quotas").</summary>
    public const string EntitlementsClaim = "entitlements";

    /// <summary>The quotas MatIdentity set for the person in the app: a JSON object, null = no limit.</summary>
    public const string QuotasClaim = "mat_quotas";

    /// <summary>The names of the person's groups at MatIdentity, only for an app whose rules send them (<see cref="AppPolicy.SendsGroups"/>).</summary>
    public const string GroupsClaim = "groups";

    public static void MapOidcEndpoints(this WebApplication app)
    {
        app.MapMethods("/connect/authorize", [HttpMethods.Get, HttpMethods.Post], AuthorizeAsync).AllowAnonymous().DisableAntiforgery();
        app.MapPost("/connect/token", TokenAsync).AllowAnonymous().DisableAntiforgery().RequireRateLimiting(RateLimits.Token);
        app.MapMethods("/connect/userinfo", [HttpMethods.Get, HttpMethods.Post], UserInfoAsync).AllowAnonymous().DisableAntiforgery();
        app.MapMethods("/connect/logout", [HttpMethods.Get, HttpMethods.Post], LogoutAsync).AllowAnonymous().DisableAntiforgery();
    }

    /// <summary>The value of <c>acr_values</c> (and of <c>acr</c>) for a sign-in with a second step.</summary>
    public const string AcrMfa = "mfa";

    private static async Task<IResult> AuthorizeAsync(HttpContext http, UserService users, ActivityService activity, PermissionService permissions, SessionService sessions,
        MfaPolicyService mfa, TwoFactorService twoFactor, TimeProvider time)
    {
        var request = http.GetOpenIddictServerRequest() ?? throw new InvalidOperationException("The OpenID Connect request cannot be retrieved.");
        var cookie = await http.AuthenticateAsync(AuthConstants.CookieScheme);
        var forceLogin = request.HasPromptValue(PromptValues.Login);
        var user = cookie.Succeeded && cookie.Principal.GetUserId() is { } id ? await users.GetAsync(id, http.RequestAborted) : null;

        // max_age: a sign-in older than that (or one whose time is unknown) is not good enough; the person signs in again (max_age=0: always, like prompt=login).
        if (user is not null && request.MaxAge is { } maxAge
            && (maxAge == 0 || cookie.Principal!.GetAuthTime() is not { } authTime || time.GetUtcNow().ToUnixTimeSeconds() - authTime > maxAge))
        {
            forceLogin = true;
        }

        if (user is null || !user.IsActive || forceLogin)
        {
            if (request.HasPromptValue(PromptValues.None))
            {
                return Forbid(Errors.LoginRequired, "The user is not signed in.");
            }

            // Back here after the sign-in, without prompt=login and max_age (else the form would come again and again).
            var returnUrl = RequestUrl(http, Parameters.Prompt, Parameters.MaxAge);
            return Results.Redirect("/Account/Login?returnUrl=" + Uri.EscapeDataString(returnUrl) + (forceLogin ? "&force=true" : string.Empty));
        }

        // May this person use this app at all, and with which role? (PermissionService: administrators, grants, groups, open to everyone.)
        var decision = await permissions.DecideAsync(user, request.ClientId ?? string.Empty, http.RequestAborted);
        if (!decision.Allowed)
        {
            await activity.WriteAsync(ActivityKind.AccessDenied, user, clientId: request.ClientId, ipAddress: http.Connection.RemoteIpAddress?.ToString(), detail: decision.Reason, ct: http.RequestAborted);
            return Results.Redirect("/Account/NoAccess?app=" + Uri.EscapeDataString(request.ClientId ?? string.Empty));
        }

        // A second step: required of the person (the setting, a group), asked for by the rules of the app, or by the app itself (acr_values=mfa).
        var wantsMfa = (request.AcrValues ?? string.Empty).Split(' ', StringSplitOptions.RemoveEmptyEntries).Contains(AcrMfa, StringComparer.Ordinal)
                       || await mfa.IsRequiredAsync(user, http.RequestAborted) || await mfa.AppRequiresAsync(request.ClientId, http.RequestAborted);
        if (wantsMfa && !cookie.Principal!.UsedMfa())
        {
            if (request.HasPromptValue(PromptValues.None))
            {
                return Forbid(Errors.InteractionRequired, "A sign-in with a second step is required.");
            }

            var back = RequestUrl(http, Parameters.Prompt);
            if (!await twoFactor.NeedsSecondStepAsync(user, http.RequestAborted))
            {
                // None yet: the person sets one up first (that counts as the second step of this sign-in) and comes back here.
                return Results.Redirect("/Account/Security?required=true&returnUrl=" + Uri.EscapeDataString(back));
            }

            // Signed in with the password alone: the second step now (step-up), as after the password; the new sign-in replaces this one.
            await SignInFlow.BeginSecondStepAsync(http, user, cookie.Properties?.IsPersistent ?? false, cookie.Principal!.GetAmr());
            return Results.Redirect("/Account/TwoFactor?returnUrl=" + Uri.EscapeDataString(back));
        }

        var identity = BuildIdentity(user, request.GetScopes(), decision, cookie.Principal!.GetAmr(), cookie.Principal!.GetAuthTime());
        // The session at MatIdentity (sid): the app hears of its end through its back-channel address, and it knows which of its sessions is meant.
        if (cookie.Principal?.GetSessionToken() is { } sessionToken)
        {
            identity.SetClaim(SessionIdClaim, SessionIds.Of(sessionToken));
            await sessions.AddClientAsync(sessionToken, request.ClientId ?? string.Empty, http.RequestAborted);
        }

        // The access token of a person is meant for the app that asked for it (its own API checks the audience).
        identity.SetResources(request.ClientId ?? string.Empty);
        identity.SetDestinations(Destinations);

        await activity.WriteAsync(ActivityKind.AppSignIn, user, clientId: request.ClientId, ipAddress: http.Connection.RemoteIpAddress?.ToString(), ct: http.RequestAborted);
        return Results.SignIn(new ClaimsPrincipal(identity), properties: null, OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
    }

    private static async Task<IResult> TokenAsync(HttpContext http, UserService users, ActivityService activity, PermissionService permissions, IOpenIddictApplicationManager applications, IOpenIddictScopeManager scopes)
    {
        var request = http.GetOpenIddictServerRequest() ?? throw new InvalidOperationException("The OpenID Connect request cannot be retrieved.");

        if (request.IsClientCredentialsGrantType())
        {
            // A machine (Mattiverse, an app calling another app): the token is the app's own, for the apps whose scopes it asked for.
            var app = await applications.FindByClientIdAsync(request.ClientId ?? string.Empty, http.RequestAborted);
            if (app is null)
            {
                return Forbid(Errors.InvalidClient, "The app is not known.");
            }

            var identity = new ClaimsIdentity(TokenValidationParameters.DefaultAuthenticationType, Claims.Name, Claims.Role);
            identity.SetClaim(Claims.Subject, request.ClientId);
            identity.SetClaim(Claims.Name, await applications.GetDisplayNameAsync(app, http.RequestAborted));
            identity.SetScopes(request.GetScopes());

            var resources = new List<string>();
            await foreach (var resource in scopes.ListResourcesAsync(identity.GetScopes(), http.RequestAborted))
            {
                resources.Add(resource);
            }

            identity.SetResources(resources);
            identity.SetDestinations(_ => [OpenIddictConstants.Destinations.AccessToken]);

            await activity.WriteAsync(ActivityKind.MachineToken, clientId: request.ClientId, ipAddress: http.Connection.RemoteIpAddress?.ToString(),
                detail: string.Join(' ', request.GetScopes()), ct: http.RequestAborted);
            return Results.SignIn(new ClaimsPrincipal(identity), properties: null, OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        }

        if (request.IsAuthorizationCodeGrantType() || request.IsRefreshTokenGrantType() || request.IsDeviceCodeGrantType())
        {
            // The principal of the code or the refresh token; the person is read again, so a disabled account or a new role takes effect at once.
            var result = await http.AuthenticateAsync(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
            var subject = result.Principal?.GetClaim(Claims.Subject);
            var user = subject is null ? null : await users.GetBySubjectAsync(subject, http.RequestAborted);
            if (result.Principal is null || user is null || !user.IsActive)
            {
                return Forbid(Errors.InvalidGrant, "The account no longer exists or is disabled.");
            }

            // The rules of the app are asked again: access taken away or a new role take effect at the next renewal.
            var decision = await permissions.DecideAsync(user, request.ClientId ?? string.Empty, http.RequestAborted);
            if (!decision.Allowed)
            {
                return Forbid(Errors.InvalidGrant, "The app is no longer given to this person.");
            }

            // How and when the person signed in stays what it was at the sign-in (a renewal is no new sign-in).
            var amr = result.Principal.GetClaims(Claims.AuthenticationMethodReference);
            var authTime = long.TryParse(result.Principal.GetClaim(Claims.AuthenticationTime), System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out var t) ? t : (long?)null;
            var identity = BuildIdentity(user, result.Principal.GetScopes(), decision, amr.Length > 0 ? amr : [SignInFlow.Amr.Password], authTime);
            identity.SetClaim(SessionIdClaim, result.Principal.GetClaim(SessionIdClaim));
            identity.SetResources(result.Principal.GetResources());
            identity.SetDestinations(Destinations);
            return Results.SignIn(new ClaimsPrincipal(identity), properties: null, OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        }

        return Forbid(Errors.UnsupportedGrantType, "This grant type is not supported.");
    }

    private static async Task<IResult> UserInfoAsync(HttpContext http, UserService users)
    {
        var result = await http.AuthenticateAsync(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        var subject = result.Principal?.GetClaim(Claims.Subject);
        var user = subject is null ? null : await users.GetBySubjectAsync(subject, http.RequestAborted);
        if (result.Principal is null || user is null || !user.IsActive)
        {
            return Results.Challenge(
                new AuthenticationProperties(new Dictionary<string, string?>
                {
                    [OpenIddictServerAspNetCoreConstants.Properties.Error] = Errors.InvalidToken,
                    [OpenIddictServerAspNetCoreConstants.Properties.ErrorDescription] = "The account no longer exists or is disabled.",
                }),
                [OpenIddictServerAspNetCoreDefaults.AuthenticationScheme]);
        }

        var claims = new Dictionary<string, object>(StringComparer.Ordinal) { [Claims.Subject] = user.Subject };
        if (result.Principal.HasScope(Scopes.Profile))
        {
            claims[Claims.Name] = user.DisplayName;
            // Only when the person has a user name (the e-mail address is the claim email).
            if (user.Username is { } username)
            {
                claims[Claims.PreferredUsername] = username;
            }
        }

        if (result.Principal.HasScope(Scopes.Email) && !string.IsNullOrEmpty(user.Email))
        {
            claims[Claims.Email] = user.Email;
            claims[Claims.EmailVerified] = user.EmailVerified;
        }

        if (result.Principal.HasScope(Scopes.Roles))
        {
            // The role of the app, as it is in the access token (none when the app decides the roles itself).
            if (result.Principal.GetClaim(Claims.Role) is { } role)
            {
                claims[Claims.Role] = role;
                // The permissions and quotas come with the role (none without it: the app decides).
                claims[EntitlementsClaim] = result.Principal.GetClaims(EntitlementsClaim).ToArray();
                if (result.Principal.FindFirst(QuotasClaim)?.Value is { Length: > 0 } quotas)
                {
                    claims[QuotasClaim] = System.Text.Json.JsonDocument.Parse(quotas).RootElement.Clone();
                }
            }

            // The groups come whoever decides the roles (only for an app whose rules send them), always as a list.
            if (result.Principal.GetClaims(GroupsClaim) is { Length: > 0 } groups)
            {
                claims[GroupsClaim] = groups.ToArray();
            }
        }

        return Results.Ok(claims);
    }

    private static async Task<IResult> LogoutAsync(HttpContext http, SessionService sessions, UserService users, ActivityService activity)
    {
        // Ends the single sign-on session here; OpenIddict then sends the person back to the app (post_logout_redirect_uri, when it is registered).
        var cookie = await http.AuthenticateAsync(AuthConstants.CookieScheme);
        if (cookie.Succeeded)
        {
            // Only an app that names the person (id_token_hint, checked by OpenIddict) signs them out at once; any other request is a link that may come
            // from anywhere, so the person confirms it first and comes back here afterwards.
            var request = http.GetOpenIddictServerRequest();
            var hinted = string.IsNullOrEmpty(request?.IdTokenHint)
                ? null
                : (await http.AuthenticateAsync(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme)).Principal?.GetClaim(Claims.Subject);
            var current = cookie.Principal.GetUserId() is { } userId ? await users.GetAsync(userId, http.RequestAborted) : null;
            if (current is not null && hinted != current.Subject)
            {
                var parameters = http.Request.HasFormContentType ? http.Request.Form.ToList() : http.Request.Query.ToList();
                var back = http.Request.PathBase + http.Request.Path + QueryString.Create(parameters);
                return Results.Redirect("/Account/Logout?returnUrl=" + Uri.EscapeDataString(back));
            }

            if (cookie.Principal.GetSessionToken() is { } token)
            {
                await sessions.InvalidateAsync(token, http.RequestAborted);
            }

            var user = cookie.Principal.GetUserId() is { } id ? await users.GetAsync(id, http.RequestAborted) : null;
            await activity.WriteAsync(ActivityKind.SignOut, user, clientId: http.GetOpenIddictServerRequest()?.ClientId,
                ipAddress: http.Connection.RemoteIpAddress?.ToString(), ct: http.RequestAborted);
            await http.SignOutAsync(AuthConstants.CookieScheme);
        }

        return Results.SignOut(new AuthenticationProperties { RedirectUri = "/Account/Login?signedOut=true" }, [OpenIddictServerAspNetCoreDefaults.AuthenticationScheme]);
    }

    /// <summary>
    /// The claims of a person, by the scopes the app asked for (<c>sub</c> always), with what the rules of the app give them there: the role, the permissions
    /// (<c>entitlements</c>) and the quotas (<c>mat_quotas</c>); none of the three when the app decides the roles itself. The names of the person's groups
    /// (<c>groups</c>) whoever decides the roles, when the rules of the app send them.
    /// </summary>
    internal static ClaimsIdentity BuildIdentity(User user, ImmutableArray<string> scopes, AccessDecision decision, IEnumerable<string> amr, long? authTime)
    {
        var identity = new ClaimsIdentity(TokenValidationParameters.DefaultAuthenticationType, Claims.Name, Claims.Role);
        identity.SetClaim(Claims.Subject, user.Subject)
            .SetClaim(Claims.Name, user.DisplayName)
            .SetClaim(Claims.PreferredUsername, user.Username)
            .SetClaim(Claims.Email, user.Email);

        // How the person signed in (RFC 8176: pwd, otp, hwk, user, mfa), its level (acr: mfa or pwd) and when (auth_time): an app can see a second step was used.
        var methods = SignInFlow.WithMfa(amr);
        identity.SetClaims(Claims.AuthenticationMethodReference, [.. methods]);
        identity.SetClaim(Claims.AuthenticationContextReference, SignInFlow.Acr(methods));
        if (authTime is { } signedInAt)
        {
            identity.AddClaim(new Claim(Claims.AuthenticationTime, signedInAt.ToString(System.Globalization.CultureInfo.InvariantCulture), ClaimValueTypes.Integer64));
        }
        if (!string.IsNullOrEmpty(user.Email))
        {
            // True once the person followed a link sent to the address (a confirmation, an invitation or a password reset).
            identity.AddClaim(new Claim(Claims.EmailVerified, user.EmailVerified ? "true" : "false", ClaimValueTypes.Boolean));
        }

        if (decision.Role is { } appRole)
        {
            identity.SetClaims(Claims.Role, [appRole]);
            if (decision.Permissions.Count > 0)
            {
                identity.SetClaims(EntitlementsClaim, [.. decision.Permissions]);
            }

            if (decision.Quotas.Count > 0)
            {
                var quotas = System.Text.Json.JsonSerializer.Serialize(decision.Quotas.OrderBy(q => q.Key, StringComparer.Ordinal).ToDictionary(q => q.Key, q => q.Value));
                identity.AddClaim(new Claim(QuotasClaim, quotas, Microsoft.IdentityModel.JsonWebTokens.JsonClaimValueTypes.Json));
            }
        }

        if (decision.Groups.Count > 0)
        {
            identity.SetClaims(GroupsClaim, [.. decision.Groups]);
        }

        identity.SetScopes(scopes);
        return identity;
    }

    /// <summary>Which token a claim goes into: only what the scopes allow, and the identity token gets the profile only when it was asked for.</summary>
    internal static IEnumerable<string> Destinations(Claim claim)
    {
        var principal = claim.Subject!;
        switch (claim.Type)
        {
            case SessionIdClaim:
                yield return OpenIddictConstants.Destinations.IdentityToken;
                yield break;

            case Claims.Subject:
            case Claims.AuthenticationMethodReference or Claims.AuthenticationContextReference or Claims.AuthenticationTime:
                yield return OpenIddictConstants.Destinations.AccessToken;
                yield return OpenIddictConstants.Destinations.IdentityToken;
                yield break;

            case Claims.Name or Claims.PreferredUsername when principal.HasScope(Scopes.Profile):
                yield return OpenIddictConstants.Destinations.AccessToken;
                yield return OpenIddictConstants.Destinations.IdentityToken;
                yield break;

            // In the access token too: an API called with a bearer token (an app on a phone, a desktop app, another app) links people by the address.
            case Claims.Email or Claims.EmailVerified when principal.HasScope(Scopes.Email):
                yield return OpenIddictConstants.Destinations.AccessToken;
                yield return OpenIddictConstants.Destinations.IdentityToken;
                yield break;

            case Claims.Role or EntitlementsClaim or QuotasClaim or GroupsClaim when principal.HasScope(Scopes.Roles):
                yield return OpenIddictConstants.Destinations.AccessToken;
                yield return OpenIddictConstants.Destinations.IdentityToken;
                yield break;

            // Never leave the server: the security stamp of OpenIddict and everything not asked for.
            default:
                yield break;
        }
    }

    /// <summary>The address of this request with its parameters (from the query or the form), without <paramref name="leaveOut"/>: where to come back to.</summary>
    private static string RequestUrl(HttpContext http, params string[] leaveOut)
    {
        var parameters = (http.Request.HasFormContentType ? http.Request.Form.ToList() : http.Request.Query.ToList())
            .Where(p => !leaveOut.Contains(p.Key, StringComparer.Ordinal))
            .ToList();
        return http.Request.PathBase + http.Request.Path + QueryString.Create(parameters);
    }

    private static IResult Forbid(string error, string description)
        => Results.Forbid(
            new AuthenticationProperties(new Dictionary<string, string?>
            {
                [OpenIddictServerAspNetCoreConstants.Properties.Error] = error,
                [OpenIddictServerAspNetCoreConstants.Properties.ErrorDescription] = description,
            }),
            [OpenIddictServerAspNetCoreDefaults.AuthenticationScheme]);
}
