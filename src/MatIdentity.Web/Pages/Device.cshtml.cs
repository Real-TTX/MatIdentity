using System.Security.Claims;
using MatIdentity.Core.Access;
using MatIdentity.Core.Activity;
using MatIdentity.Core.Auth;
using MatIdentity.Core.Clients;
using MatIdentity.Core.Entities;
using MatIdentity.Core.Users;
using MatIdentity.Web.Infrastructure;
using Microsoft.AspNetCore;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.RateLimiting;
using OpenIddict.Abstractions;
using OpenIddict.Server.AspNetCore;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace MatIdentity.Web.Pages;

/// <summary>
/// "Connect a device" (the device flow, RFC 8628): a TV, a desktop or a command-line app shows a short code and this address (<c>/connect/verify</c>); the person signs in
/// here, types the code (or opens the link with it), sees which app asks and connects it. The device then gets its tokens at <c>/connect/token</c>. The same rules as a
/// sign-in in the browser: who may use the app, and a second step when the person, a group or the app requires one. OpenIddict checks the code
/// (<see cref="OpenIddictServerAspNetCoreDefaults.AuthenticationScheme"/>); a code works once and for a few minutes.
/// </summary>
[EnableRateLimiting(RateLimits.SignIn)]
public class DeviceModel : PageModel
{
    private readonly UserService _users;
    private readonly ClientService _clients;
    private readonly PermissionService _permissions;
    private readonly MfaPolicyService _mfa;
    private readonly TwoFactorService _twoFactor;
    private readonly ActivityService _activity;

    public DeviceModel(UserService users, ClientService clients, PermissionService permissions, MfaPolicyService mfa, TwoFactorService twoFactor, ActivityService activity)
    {
        _users = users;
        _clients = clients;
        _permissions = permissions;
        _mfa = mfa;
        _twoFactor = twoFactor;
        _activity = activity;
    }

    /// <summary>The code as the person typed it or the link carried it.</summary>
    public string? UserCode { get; private set; }

    /// <summary>The name of the app that asks (the code is valid), or null.</summary>
    public string? AppName { get; private set; }

    public string? ErrorMessage { get; private set; }

    /// <summary>The device is connected (back here after the confirmation).</summary>
    [BindProperty(SupportsGet = true)]
    public bool Done { get; set; }

    /// <summary>The person said no.</summary>
    [BindProperty(SupportsGet = true)]
    public bool Denied { get; set; }

    public async Task<IActionResult> OnGetAsync()
    {
        var request = HttpContext.GetOpenIddictServerRequest();
        UserCode = request?.UserCode;
        if (string.IsNullOrEmpty(UserCode) || Done || Denied)
        {
            return Page();
        }

        var (clientId, problem) = await CheckCodeAsync();
        if (problem is not null)
        {
            ErrorMessage = problem;
            return Page();
        }

        return await SecondStepAsync(clientId!) ?? Page();
    }

    public async Task<IActionResult> OnPostAcceptAsync()
    {
        var ct = HttpContext.RequestAborted;
        UserCode = HttpContext.GetOpenIddictServerRequest()?.UserCode;
        var (clientId, problem) = await CheckCodeAsync();
        if (problem is not null || User.GetUserId() is not { } id || await _users.GetAsync(id, ct) is not { IsActive: true } user)
        {
            ErrorMessage = problem ?? "Sign in again.";
            return Page();
        }

        if (await SecondStepAsync(clientId!) is { } detour)
        {
            return detour;
        }

        var decision = await _permissions.DecideAsync(user, clientId!, ct);
        if (!decision.Allowed)
        {
            await _activity.WriteAsync(ActivityKind.AccessDenied, user, clientId: clientId, ipAddress: Ip(), detail: decision.Reason + " (device)", ct: ct);
            ErrorMessage = $"You may not use {AppName}. Ask an administrator for access.";
            return Page();
        }

        var code = await HttpContext.AuthenticateAsync(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        var identity = OidcEndpoints.BuildIdentity(user, code.Principal!.GetScopes(), decision, User.GetAmr(), User.GetAuthTime());
        identity.SetResources(clientId!);
        identity.SetDestinations(OidcEndpoints.Destinations);
        await _activity.WriteAsync(ActivityKind.AppSignIn, user, clientId: clientId, ipAddress: Ip(), detail: "Device connected with a code", ct: ct);

        // OpenIddict lets the device in and sends the person back here.
        return SignIn(new ClaimsPrincipal(identity), new AuthenticationProperties { RedirectUri = "/connect/verify?done=true" }, OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
    }

    public IActionResult OnPostDeny()
        => Forbid(new AuthenticationProperties { RedirectUri = "/connect/verify?denied=true" }, OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);

    /// <summary>The app of a valid code, or why the code does not work.</summary>
    private async Task<(string? ClientId, string? Problem)> CheckCodeAsync()
    {
        var result = await HttpContext.AuthenticateAsync(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        if (!result.Succeeded || result.Principal?.GetClaim(Claims.ClientId) is not { Length: > 0 } clientId)
        {
            return (null, "This code is not right or has expired. Check the code on the device, or start again there.");
        }

        AppName = (await _clients.GetAsync(clientId, HttpContext.RequestAborted))?.DisplayName ?? clientId;
        return (clientId, null);
    }

    /// <summary>
    /// When the person, a group or the app requires a second step and this sign-in had none: to the second step (or, without one, to setting one up) and back here
    /// with the code. Null: go on.
    /// </summary>
    private async Task<IActionResult?> SecondStepAsync(string clientId)
    {
        var ct = HttpContext.RequestAborted;
        if (User.UsedMfa() || User.GetUserId() is not { } id || await _users.GetAsync(id, ct) is not { } user
            || !(await _mfa.IsRequiredAsync(user, ct) || await _mfa.AppRequiresAsync(clientId, ct)))
        {
            return null;
        }

        var back = "/connect/verify?user_code=" + Uri.EscapeDataString(UserCode ?? string.Empty);
        if (!await _twoFactor.NeedsSecondStepAsync(user, ct))
        {
            return Redirect("/Account/Security?required=true&returnUrl=" + Uri.EscapeDataString(back));
        }

        var cookie = await HttpContext.AuthenticateAsync(AuthConstants.CookieScheme);
        await SignInFlow.BeginSecondStepAsync(HttpContext, user, cookie.Properties?.IsPersistent ?? false, User.GetAmr());
        return Redirect("/Account/TwoFactor?returnUrl=" + Uri.EscapeDataString(back));
    }

    private string? Ip() => HttpContext.Connection.RemoteIpAddress?.ToString();
}
