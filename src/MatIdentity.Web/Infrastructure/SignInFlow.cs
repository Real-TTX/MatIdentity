using System.Security.Claims;
using MatIdentity.Core.Activity;
using MatIdentity.Core.Auth;
using MatIdentity.Core.Entities;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Caching.Memory;

namespace MatIdentity.Web.Infrastructure;

/// <summary>
/// The end of every sign-in (password alone, password and code, password and passkey, passkey alone): the session in the database, the cookie,
/// the line in the activity list. And the state between the password and the second step: a short cookie of its own (five minutes) that says
/// whose password was right, never a session.
/// </summary>
public static class SignInFlow
{
    /// <summary>The cookie between the password and the second step.</summary>
    public const string TwoFactorScheme = "MatIdentity.TwoFactor";

    private const string RememberClaim = "matidentity:remember";

    /// <summary>Wrong codes in a row before the person has to start with the password again.</summary>
    public const int MaxSecondStepAttempts = 5;

    /// <summary>The methods of a sign-in (RFC 8176), as the tokens carry them in <c>amr</c>.</summary>
    public static class Amr
    {
        public const string Password = "pwd";

        /// <summary>A code: of the authenticator app, or a recovery code.</summary>
        public const string Otp = "otp";

        /// <summary>A key: a security key or a passkey (proof of a private key on a device).</summary>
        public const string HardwareKey = "hwk";

        /// <summary>The person was there and verified (fingerprint, face, PIN of a passkey).</summary>
        public const string User = "user";

        /// <summary>More than one factor.</summary>
        public const string Mfa = "mfa";
    }

    /// <summary>
    /// The methods of a sign-in, with <c>mfa</c> added when they are two factors: something known (the password) and something held (a code or a key), or a passkey
    /// with user verification (a key and a fingerprint or PIN).
    /// </summary>
    public static IReadOnlyList<string> WithMfa(IEnumerable<string> methods)
    {
        var all = methods.Distinct(StringComparer.Ordinal).Where(m => m != Amr.Mfa).ToList();
        var held = all.Contains(Amr.Otp) || all.Contains(Amr.HardwareKey);
        var known = all.Contains(Amr.Password) || all.Contains(Amr.User);
        if (held && known)
        {
            all.Add(Amr.Mfa);
        }

        return all;
    }

    /// <summary>The value of <c>acr</c>: <c>mfa</c> for a sign-in with two factors, else <c>pwd</c> (MatIdentity's two levels; an app asks with <c>acr_values=mfa</c>).</summary>
    public static string Acr(IEnumerable<string> amr) => amr.Contains(Amr.Mfa) ? "mfa" : "pwd";

    public static async Task CompleteAsync(HttpContext http, User user, bool remember, string? how, IEnumerable<string> amr)
    {
        var services = http.RequestServices;
        var sessions = services.GetRequiredService<SessionService>();

        // A new sign-in replaces the session this browser had (another person may have used it).
        var previous = await http.AuthenticateAsync(AuthConstants.CookieScheme);
        if (previous.Succeeded && previous.Principal.GetSessionToken() is { } token)
        {
            await sessions.InvalidateAsync(token, http.RequestAborted);
        }

        var ip = http.Connection.RemoteIpAddress?.ToString();
        var session = await sessions.CreateAsync(user.Id, http.Request.Headers.UserAgent.ToString(), ip, http.RequestAborted);
        await http.SignInAsync(AuthConstants.CookieScheme, PrincipalFactory.Build(user, session.Token, WithMfa(amr)), new AuthenticationProperties { IsPersistent = remember });
        await http.SignOutAsync(TwoFactorScheme);
        services.GetRequiredService<IMemoryCache>().Remove(AttemptsKey(user.Id));
        await services.GetRequiredService<AuthService>().ClearFailuresAsync(user.Id, http.RequestAborted);
        await services.GetRequiredService<ActivityService>().WriteAsync(ActivityKind.SignIn, user, ipAddress: ip, detail: how, ct: http.RequestAborted);
    }

    /// <summary>
    /// Writes the cookie again with the current values of <paramref name="user"/> (a new theme, a password changed), for the same session and as persistent as
    /// it was: "stay signed in" survives it.
    /// </summary>
    public static async Task RenewCookieAsync(HttpContext http, User user)
    {
        await RenewCookieAsync(http, user, addAmr: null);
    }

    /// <summary>
    /// The cookie again, with <paramref name="addAmr"/> added to how the person signed in: they set up their first second step (an authenticator app confirmed with
    /// a code, a key), so the sign-in they are in counts as one with two factors (else a required second step would ask for it again at once).
    /// </summary>
    public static async Task RenewCookieAsync(HttpContext http, User user, IEnumerable<string>? addAmr)
    {
        var current = await http.AuthenticateAsync(AuthConstants.CookieScheme);
        var previous = current.Principal ?? http.User;
        var amr = addAmr is null ? previous.GetAmr() : WithMfa(previous.GetAmr().Concat(addAmr));
        var principal = PrincipalFactory.Build(user, previous.GetSessionToken() ?? string.Empty, amr, previous.GetAuthTime());
        await http.SignInAsync(AuthConstants.CookieScheme, principal, new AuthenticationProperties { IsPersistent = current.Properties?.IsPersistent ?? false });
        http.User = principal;
    }

    /// <summary>
    /// Remembers that the first step of <paramref name="user"/> is done (<paramref name="amr"/>: the password; or, when an app asks for a second step of a person signed in
    /// already, how they signed in then); the second step is next.
    /// </summary>
    public static Task BeginSecondStepAsync(HttpContext http, User user, bool remember, IEnumerable<string>? amr = null)
    {
        var claims = new List<Claim> { new(ClaimTypes.NameIdentifier, user.Id.ToString()), new(RememberClaim, remember ? "true" : "false") };
        claims.AddRange((amr ?? [Amr.Password]).Distinct(StringComparer.Ordinal).Select(m => new Claim(AuthConstants.AmrClaim, m)));
        return http.SignInAsync(TwoFactorScheme, new ClaimsPrincipal(new ClaimsIdentity(claims, TwoFactorScheme)));
    }

    /// <summary>Whose first step was right (whether to stay signed in, and how), or null when the five minutes are over or nobody started.</summary>
    public static async Task<PendingSignIn?> PendingAsync(HttpContext http)
    {
        var result = await http.AuthenticateAsync(TwoFactorScheme);
        return result.Succeeded && long.TryParse(result.Principal.FindFirstValue(ClaimTypes.NameIdentifier), out var id)
            ? new PendingSignIn(id, result.Principal.FindFirstValue(RememberClaim) == "true", result.Principal.GetAmr())
            : null;
    }

    /// <summary>Counts a wrong code; true when the person has to start again (the pending state is gone then).</summary>
    public static async Task<bool> FailedAttemptAsync(HttpContext http, long userId)
    {
        var cache = http.RequestServices.GetRequiredService<IMemoryCache>();
        var attempts = cache.Get<int>(AttemptsKey(userId)) + 1;
        cache.Set(AttemptsKey(userId), attempts, TimeSpan.FromMinutes(15));
        if (attempts < MaxSecondStepAttempts)
        {
            return false;
        }

        cache.Remove(AttemptsKey(userId));
        await http.SignOutAsync(TwoFactorScheme);
        return true;
    }

    private static string AttemptsKey(long userId) => "second-step-attempts:" + userId;
}

/// <summary>A sign-in between its first and its second step: whose, whether to stay signed in, and the methods so far.</summary>
public sealed record PendingSignIn(long UserId, bool Remember, IReadOnlyList<string> Amr);
