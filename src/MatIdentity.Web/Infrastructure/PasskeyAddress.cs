using System.Net;

namespace MatIdentity.Web.Infrastructure;

/// <summary>
/// Whether passkeys and security keys work at the address MatIdentity was opened with. Browsers bind them to a name (a domain, <c>localhost</c>) and refuse an
/// IP address such as <c>127.0.0.1</c> with a SecurityError, so the pages offer none there and the endpoints (<see cref="PasskeyEndpoints"/>) say why. The
/// authenticator app and the recovery codes work at every address. <c>wwwroot/js/matidentity.js</c> asks the same of the address the browser shows.
/// </summary>
public static class PasskeyAddress
{
    /// <summary>What a person reads where the buttons would be (the same words in matidentity.js).</summary>
    public const string NeedsName = "Passkeys and security keys need an address with a name (a domain or a free address), not an IP address.";

    /// <summary>The address of the request has a name; false for an IPv4 or IPv6 address.</summary>
    public static bool HasName(HttpRequest request) => HasName(request.Host.Host);

    /// <summary><paramref name="host"/> (without a port; IPv6 in its brackets) is a name; false for an IPv4 or IPv6 address.</summary>
    public static bool HasName(string host) => !IPAddress.TryParse(host, out _);
}
