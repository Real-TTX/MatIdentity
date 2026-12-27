using System.Net;
using System.Net.Http.Json;
using System.Text.RegularExpressions;
using MatIdentity.Core.Auth;
using MatIdentity.Web.Infrastructure;
using Microsoft.Extensions.DependencyInjection;

namespace MatIdentity.Tests;

/// <summary>
/// Browsers make and use passkeys only at a name: at an IP address (MatOS without a domain opens MatIdentity at <c>127.0.0.1</c>) no page offers one and the
/// endpoints say why; at <c>localhost</c> and at a domain everything stays as it was.
/// </summary>
[Collection(TestCollection.Name)]
public sealed partial class PasskeyAddressTests
{
    private const string IpAddress = "http://127.0.0.1:2300";

    private readonly IdentityFactory _site;

    public PasskeyAddressTests(IdentityFactory site)
    {
        _site = site;
    }

    [GeneratedRegex(@"var ipAddress = /(.+)/\.test\(location\.hostname\);")]
    private static partial Regex ScriptRuleRegex();

    /// <summary>The hosts as a browser names them (<c>location.hostname</c>) and as the request has them.</summary>
    [Theory]
    [InlineData("localhost", true)]
    [InlineData("id.example.com", true)]
    [InlineData("matidentity", true)]
    [InlineData("127.0.0.1.example.com", true)]
    [InlineData("10-0-0-5.example.com", true)]
    [InlineData("127.0.0.1", false)]
    [InlineData("192.168.178.20", false)]
    [InlineData("[::1]", false)]
    [InlineData("[fd00::1234]", false)]
    public async Task The_server_and_the_script_agree_which_address_has_a_name(string host, bool hasName)
    {
        Assert.Equal(hasName, PasskeyAddress.HasName(host));

        var script = await _site.Browser().GetStringAsync("/js/matidentity.js");
        var rule = ScriptRuleRegex().Match(script);
        Assert.True(rule.Success, "matidentity.js no longer checks location.hostname");
        Assert.Equal(!hasName, Regex.IsMatch(host, rule.Groups[1].Value, RegexOptions.ECMAScript));
        Assert.Contains("'" + PasskeyAddress.NeedsName + "'", script);
    }

    [Theory]
    [InlineData("http://localhost", true)]
    [InlineData("https://id.example.com", true)]
    [InlineData(IpAddress, false)]
    [InlineData("http://[::1]:2300", false)]
    public async Task The_sign_in_offers_a_passkey_only_at_a_name(string address, bool offered)
    {
        var login = await _site.Browser(address).GetStringAsync("/Account/Login");
        Assert.Contains("name=\"Input.Password\"", login);
        Assert.Equal(offered, login.Contains("data-passkey-signin", StringComparison.Ordinal));
        Assert.Equal(offered, login.Contains("Sign in with a passkey", StringComparison.Ordinal));
    }

    [Fact]
    public async Task At_an_ip_address_the_security_page_says_why_and_keeps_the_authenticator_app()
    {
        var person = await OidcKit.PersonAsync(_site, "ip-ida");

        // At localhost: both kinds with their buttons, no such sentence.
        var named = _site.Browser();
        await IdentityFactory.SignInAsync(named, "/Account/Login", "ip-ida", OidcKit.Password);
        var usual = await named.GetStringAsync("/Account/Security");
        Assert.Contains("data-passkey-register=\"security-key\"", usual);
        Assert.Contains("data-passkey-register=\"passkey\"", usual);
        Assert.DoesNotContain(PasskeyAddress.NeedsName, usual);
        Assert.Contains("a security key or a passkey", await named.GetStringAsync("/Account/Security?required=true"));

        // At the IP address: the sentence once, no button, the authenticator app as before.
        var browser = _site.Browser(IpAddress);
        await IdentityFactory.SignInAsync(browser, "/Account/Login", "ip-ida", OidcKit.Password);
        var security = await browser.GetStringAsync("/Account/Security?required=true");
        Assert.Single(Regex.Matches(security, Regex.Escape(PasskeyAddress.NeedsName)));
        Assert.DoesNotContain("data-passkey-register", security);
        Assert.DoesNotContain("data-passkey-add", security);
        Assert.Contains("Set up an authenticator app", security);
        Assert.Contains("A second step is required.", security);
        Assert.DoesNotContain("a security key or a passkey", security);
        Assert.DoesNotContain("a security key or a passkey", await browser.GetStringAsync("/"));

        // A passkey from an address with a name is still listed and can be removed.
        await AddPasskeyAsync(person.Id, "Laptop of Ida");
        browser = _site.Browser(IpAddress);
        var next = await IdentityFactory.SignInAsync(browser, "/Account/Login", "ip-ida", OidcKit.Password);
        Assert.StartsWith("/Account/TwoFactor", next);
        var recovery = await RecoveryCodesAsync(person.Id);
        Assert.Equal(HttpStatusCode.Redirect, (await IdentityFactory.PostFormAsync(browser, next, new() { ["Code"] = recovery[0] })).StatusCode);
        security = await browser.GetStringAsync("/Account/Security");
        Assert.Contains("aria-label=\"Remove Laptop of Ida\"", security);
        Assert.Contains(PasskeyAddress.NeedsName, security);
        var id = Regex.Match(security, @"name=""id"" value=""(\d+)""").Groups[1].Value;
        await IdentityFactory.PostFormAsync(browser, "/Account/Security", new() { ["id"] = id }, "/Account/Security?handler=DeletePasskey");
        Assert.DoesNotContain("Remove Laptop of Ida", await browser.GetStringAsync("/Account/Security"));
    }

    [Fact]
    public async Task At_an_ip_address_the_second_step_asks_for_a_recovery_code_instead_of_the_key()
    {
        var person = await OidcKit.PersonAsync(_site, "ip-kim");
        await AddPasskeyAsync(person.Id, "Phone");

        // Only a key: no button that cannot work, and the way out.
        var browser = _site.Browser(IpAddress);
        var page = await browser.GetStringAsync(await IdentityFactory.SignInAsync(browser, "/Account/Login", "ip-kim", OidcKit.Password));
        Assert.DoesNotContain("data-passkey-signin", page);
        Assert.Contains("does not work at an IP address.", page);
        Assert.Contains("An administrator can reset your second step.", page);

        // With recovery codes: one of them.
        await RecoveryCodesAsync(person.Id);
        browser = _site.Browser(IpAddress);
        page = await browser.GetStringAsync(await IdentityFactory.SignInAsync(browser, "/Account/Login", "ip-kim", OidcKit.Password));
        Assert.DoesNotContain("data-passkey-signin", page);
        Assert.Contains("Enter one of your recovery codes.", page);
        Assert.Contains("name=\"Code\"", page);

        // At localhost: the key, as before.
        var named = _site.Browser();
        page = await named.GetStringAsync(await IdentityFactory.SignInAsync(named, "/Account/Login", "ip-kim", OidcKit.Password));
        Assert.Contains("data-passkey-signin=\"second-step\"", page);
        Assert.Contains("Use your security key or passkey, or one of your recovery codes.", page);
    }

    [Fact]
    public async Task At_an_ip_address_the_endpoints_refuse_with_the_same_sentence()
    {
        var browser = _site.Browser(IpAddress);
        await RefusedAsync(await browser.PostAsJsonAsync("/api/passkeys/signin/options", new { mode = "passkey" }));

        await IdentityFactory.SignInAsync(browser, "/Account/Login");
        await RefusedAsync(await browser.PostAsJsonAsync("/api/passkeys/register/options", new { kind = "passkey" }));
        await RefusedAsync(await browser.PostAsJsonAsync("/api/passkeys/register/options", new { kind = "security-key" }));

        // At a name the ceremony starts, for that name.
        var named = await _site.Browser("https://id.example.com").PostAsJsonAsync("/api/passkeys/signin/options", new { mode = "passkey" });
        Assert.Equal(HttpStatusCode.OK, named.StatusCode);
        Assert.Contains("\"rpId\":\"id.example.com\"", await named.Content.ReadAsStringAsync());
    }

    private static async Task RefusedAsync(HttpResponseMessage response)
    {
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Contains(PasskeyAddress.NeedsName, await response.Content.ReadAsStringAsync());
    }

    private async Task AddPasskeyAsync(long userId, string name)
    {
        using var scope = _site.Services.CreateScope();
        await scope.ServiceProvider.GetRequiredService<PasskeyService>().AddAsync(userId, Guid.NewGuid().ToString("N"), [1, 2, 3], 0, Guid.Empty, name, isSecurityKey: false);
    }

    private async Task<IReadOnlyList<string>> RecoveryCodesAsync(long userId)
    {
        using var scope = _site.Services.CreateScope();
        return await scope.ServiceProvider.GetRequiredService<TwoFactorService>().RenewRecoveryCodesAsync(userId);
    }
}
