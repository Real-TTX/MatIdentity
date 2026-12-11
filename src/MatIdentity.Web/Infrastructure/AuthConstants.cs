namespace MatIdentity.Web.Infrastructure;

/// <summary>Names for the authentication scheme and the custom claims MatIdentity stores in the cookie.</summary>
public static class AuthConstants
{
    public const string CookieScheme = "MatIdentity";

    public const string SessionTokenClaim = "matidentity:session-token";
    public const string DisplayNameClaim = "matidentity:display-name";
    public const string MustChangePasswordClaim = "matidentity:must-change-password";
    public const string ThemeClaim = "matidentity:theme";

    /// <summary>How the person signed in (one claim per method, RFC 8176): what the tokens carry as <c>amr</c>.</summary>
    public const string AmrClaim = "matidentity:amr";

    /// <summary>When the person signed in (seconds since 1970): <c>auth_time</c>, and what <c>max_age</c> is measured against.</summary>
    public const string AuthTimeClaim = "matidentity:auth-time";
}
