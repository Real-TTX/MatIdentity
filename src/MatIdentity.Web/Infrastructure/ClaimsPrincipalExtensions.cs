using System.Security.Claims;
using MatIdentity.Core.Entities;

namespace MatIdentity.Web.Infrastructure;

/// <summary>Convenience accessors for the MatIdentity claims stored on the authenticated principal.</summary>
public static class ClaimsPrincipalExtensions
{
    public static long? GetUserId(this ClaimsPrincipal principal)
    {
        var value = principal.FindFirstValue(ClaimTypes.NameIdentifier);
        return long.TryParse(value, out var id) ? id : null;
    }

    public static string GetDisplayName(this ClaimsPrincipal principal)
        => principal.FindFirstValue(AuthConstants.DisplayNameClaim)
           ?? principal.Identity?.Name
           ?? "Unknown";

    public static string? GetUsername(this ClaimsPrincipal principal)
        => principal.Identity?.Name;

    public static string? GetSessionToken(this ClaimsPrincipal principal)
        => principal.FindFirstValue(AuthConstants.SessionTokenClaim);

    public static bool MustChangePassword(this ClaimsPrincipal principal)
        => string.Equals(principal.FindFirstValue(AuthConstants.MustChangePasswordClaim), "true", StringComparison.OrdinalIgnoreCase);

    public static UserRole GetRole(this ClaimsPrincipal principal)
        => Enum.TryParse<UserRole>(principal.FindFirstValue(ClaimTypes.Role), out var role) ? role : UserRole.User;

    public static string GetTheme(this ClaimsPrincipal principal)
        => principal.FindFirstValue(AuthConstants.ThemeClaim) ?? "system";

    public static bool IsAdmin(this ClaimsPrincipal principal)
        => principal.IsInRole(nameof(UserRole.Admin));

    /// <summary>How the person signed in (<c>pwd</c>, <c>otp</c>, <c>hwk</c>, <c>mfa</c>); a cookie from before MatIdentity kept it says <c>pwd</c>.</summary>
    public static IReadOnlyList<string> GetAmr(this ClaimsPrincipal principal)
        => principal.FindAll(AuthConstants.AmrClaim).Select(c => c.Value).ToList() is { Count: > 0 } amr ? amr : [SignInFlow.Amr.Password];

    /// <summary>The sign-in used a second step (or a passkey, which is two factors itself).</summary>
    public static bool UsedMfa(this ClaimsPrincipal principal) => principal.GetAmr().Contains(SignInFlow.Amr.Mfa);

    /// <summary>When the person signed in (seconds since 1970), or null for a cookie from before MatIdentity kept it.</summary>
    public static long? GetAuthTime(this ClaimsPrincipal principal)
        => long.TryParse(principal.FindFirstValue(AuthConstants.AuthTimeClaim), System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out var time) ? time : null;
}
