using System.Security.Claims;
using MatIdentity.Core.Entities;

namespace MatIdentity.Web.Infrastructure;

/// <summary>
/// Builds the <see cref="ClaimsPrincipal"/> stored in the auth cookie after a successful login. Besides who the person is, it keeps how they signed in
/// (<see cref="AuthConstants.AmrClaim"/>: <c>pwd</c>, <c>otp</c>, <c>hwk</c>, <c>mfa</c>, RFC 8176) and when (<see cref="AuthConstants.AuthTimeClaim"/>, seconds since 1970):
/// the tokens of the apps carry both as <c>amr</c>, <c>acr</c> and <c>auth_time</c>.
/// </summary>
public static class PrincipalFactory
{
    public static ClaimsPrincipal Build(User user, string sessionToken, IEnumerable<string>? amr = null, long? authTime = null)
    {
        var claims = new List<Claim>
        {
            new(ClaimTypes.NameIdentifier, user.Id.ToString()),
            new(ClaimTypes.Name, user.Login),
            new(ClaimTypes.Role, user.Role.ToString()),
            new(AuthConstants.DisplayNameClaim, user.DisplayName),
            new(AuthConstants.SessionTokenClaim, sessionToken),
            new(AuthConstants.MustChangePasswordClaim, user.MustChangePassword ? "true" : "false"),
            new(AuthConstants.ThemeClaim, user.Theme),
            new(AuthConstants.AuthTimeClaim, (authTime ?? DateTimeOffset.UtcNow.ToUnixTimeSeconds()).ToString(System.Globalization.CultureInfo.InvariantCulture)),
        };

        claims.AddRange((amr ?? []).Distinct(StringComparer.Ordinal).Select(method => new Claim(AuthConstants.AmrClaim, method)));
        var identity = new ClaimsIdentity(claims, AuthConstants.CookieScheme);
        return new ClaimsPrincipal(identity);
    }

    /// <summary>The cookie again with the current values of <paramref name="user"/>, keeping how and when the person signed in (<paramref name="previous"/>).</summary>
    public static ClaimsPrincipal Rebuild(User user, string sessionToken, ClaimsPrincipal previous, IEnumerable<string>? addAmr = null)
        => Build(user, sessionToken, previous.GetAmr().Concat(addAmr ?? []), previous.GetAuthTime());
}
