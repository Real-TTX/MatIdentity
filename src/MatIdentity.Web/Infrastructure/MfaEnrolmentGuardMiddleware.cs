using MatIdentity.Core.Auth;
using MatIdentity.Core.Users;

namespace MatIdentity.Web.Infrastructure;

/// <summary>
/// While a person has to use a second step (the setting, or a group: <see cref="MfaPolicyService.IsRequiredAsync"/>) and has none, every page sends them to the security
/// page of their account (<c>/Account/Security?required=true</c>), with the address that was asked for as <c>returnUrl</c>. <c>/connect/authorize</c> decides itself (it also
/// knows the app, which may ask for a second step of its own). The account pages, signing out, files, the passkey endpoints and the machine endpoints stay open.
/// The decision is made on every request, so a changed setting takes effect at once and a person who sets one up is let through at once.
/// </summary>
public sealed class MfaEnrolmentGuardMiddleware
{
    private const string SetupPath = "/Account/Security";
    private readonly RequestDelegate _next;

    public MfaEnrolmentGuardMiddleware(RequestDelegate next)
    {
        _next = next;
    }

    public async Task InvokeAsync(HttpContext context, UserService users, MfaPolicyService mfa)
    {
        var path = context.Request.Path;
        if (context.User.Identity?.IsAuthenticated == true
            && !path.StartsWithSegments("/Account")
            && !path.StartsWithSegments("/connect")
            && !path.StartsWithSegments("/api")
            && !path.StartsWithSegments("/scim")
            && !Paths.IsOpenBeforeSignIn(path)
            && context.User.GetUserId() is { } id
            && await users.GetAsync(id, context.RequestAborted) is { } user
            && await mfa.MustSetUpAsync(user, ct: context.RequestAborted))
        {
            var target = SetupPath + "?required=true";
            if (HttpMethods.IsGet(context.Request.Method))
            {
                target += "&returnUrl=" + Uri.EscapeDataString(context.Request.PathBase + path + context.Request.QueryString);
            }

            context.Response.Redirect(target);
            return;
        }

        await _next(context);
    }
}
