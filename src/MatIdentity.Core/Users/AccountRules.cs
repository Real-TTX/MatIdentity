using System.Text.RegularExpressions;
using MatIdentity.Core.Configuration;

namespace MatIdentity.Core.Users;

/// <summary>
/// The rules of the e-mail address and the user name, shared by every way an account is made or changed (setup, seed, registration, People, SCIM, the API):
/// the e-mail address is required and unique without regard to case; the user name is optional, unique without regard to case and never contains an "@",
/// so nobody can take somebody else's e-mail address as their user name and with it their sign-in and their password link.
/// </summary>
public static partial class AccountRules
{
    public const int MaxUsernameLength = 64;

    public const int MaxEmailLength = 256;

    [GeneratedRegex("^[A-Za-z0-9._-]+$")]
    private static partial Regex UsernameRegex();

    /// <summary>A user name as it is stored: trimmed, null when empty.</summary>
    public static string? NormalizeUsername(string? username)
        => string.IsNullOrWhiteSpace(username) ? null : username.Trim();

    /// <summary>An e-mail address as it is stored: trimmed, null when empty.</summary>
    public static string? NormalizeEmail(string? email)
        => string.IsNullOrWhiteSpace(email) ? null : email.Trim();

    /// <summary>What is wrong with a user name (null: fine, or none given).</summary>
    public static string? CheckUsername(string? username)
    {
        var value = NormalizeUsername(username);
        if (value is null)
        {
            return null;
        }

        if (value.Contains('@'))
        {
            return "A username cannot contain @: sign in with your e-mail address instead.";
        }

        if (value.Length > MaxUsernameLength || !UsernameRegex().IsMatch(value))
        {
            return $"Use up to {MaxUsernameLength} letters, digits and . _ -.";
        }

        return null;
    }

    /// <summary>What is wrong with an e-mail address (null: fine). It is required.</summary>
    public static string? CheckEmail(string? email)
    {
        var value = NormalizeEmail(email);
        if (value is null)
        {
            return "Please enter an e-mail address.";
        }

        return value.Length > MaxEmailLength || !SystemConfigService.IsMailAddress(value) ? "Please enter a valid e-mail address." : null;
    }

    /// <summary>What a person typed into the sign-in field looks like an e-mail address (only those have an "@").</summary>
    public static bool LooksLikeEmail(string login) => login.Contains('@');
}

/// <summary>An account would break the rules of <see cref="AccountRules"/> (a page checks first and shows the messages; this is the last guard).</summary>
public sealed class AccountRuleException(IReadOnlyDictionary<string, string> errors)
    : InvalidOperationException(string.Join(" ", errors.Values))
{
    /// <summary>The field (<c>username</c>, <c>email</c>) and its message.</summary>
    public IReadOnlyDictionary<string, string> Errors { get; } = errors;
}
