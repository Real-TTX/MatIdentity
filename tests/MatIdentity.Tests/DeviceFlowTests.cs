using System.Net;
using System.Text.Json;
using MatIdentity.Core.Clients;
using MatIdentity.Web.Infrastructure;

namespace MatIdentity.Tests;

/// <summary>
/// Devices and native apps: the device flow (RFC 8628) with the page "Connect a device" at <c>/connect/verify</c>, and the addresses of native apps (a loopback address
/// with any port, RFC 8252 7.3, and the private schemes <c>info.schmoldt.*</c>, RFC 8252 7.1).
/// </summary>
[Collection(TestCollection.Name)]
public sealed class DeviceFlowTests
{
    private readonly IdentityFactory _site;

    public DeviceFlowTests(IdentityFactory site)
    {
        _site = site;
    }

    [Fact]
    public async Task A_device_gets_its_tokens_once_the_person_connects_it_with_the_code()
    {
        await OidcKit.RegisterAsync(_site, "kit-tv", new { allowSignIn = false, allowDevice = true, redirectUris = Array.Empty<string>() }, isPublic: true, redirects: []);

        // The device asks: a code for the person, one for itself, and where the person goes.
        var device = await PostAsync("/connect/device", new() { ["client_id"] = "kit-tv", ["scope"] = "openid profile email offline_access" });
        Assert.Equal(HttpStatusCode.OK, device.Status);
        var userCode = device.Body.GetProperty("user_code").GetString()!;
        var deviceCode = device.Body.GetProperty("device_code").GetString()!;
        Assert.EndsWith("/connect/verify", device.Body.GetProperty("verification_uri").GetString());
        Assert.Contains("user_code=", device.Body.GetProperty("verification_uri_complete").GetString());

        // Nobody confirmed yet: the device waits.
        var tokenForm = new Dictionary<string, string> { ["grant_type"] = "urn:ietf:params:oauth:grant-type:device_code", ["device_code"] = deviceCode, ["client_id"] = "kit-tv" };
        var pending = await PostAsync("/connect/token", tokenForm);
        Assert.Equal("authorization_pending", pending.Body.GetProperty("error").GetString());

        // The page asks a person who is not signed in to sign in first, and comes back with the code.
        var browser = _site.Browser();
        var toLogin = await browser.GetAsync("/connect/verify?user_code=" + Uri.EscapeDataString(userCode));
        Assert.Equal(HttpStatusCode.Redirect, toLogin.StatusCode);
        Assert.Contains("/Account/Login", toLogin.Headers.Location!.ToString());
        await IdentityFactory.SignInAsync(browser, "/Account/Login");

        // A wrong code says so; the right one shows the app.
        Assert.Contains("is not right or has expired", await browser.GetStringAsync("/connect/verify?user_code=WRONG-CODE"));
        var empty = await browser.GetStringAsync("/connect/verify");
        Assert.Contains("Connect a device", empty);
        var page = await browser.GetStringAsync("/connect/verify?user_code=" + Uri.EscapeDataString(userCode));
        Assert.Contains("kit-tv", page);
        var accept = await browser.PostAsync("/connect/verify?handler=Accept", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = OidcKit.AntiforgeryToken(page),
            ["user_code"] = userCode,
        }));
        Assert.Equal(HttpStatusCode.Redirect, accept.StatusCode);
        Assert.Contains("done=true", accept.Headers.Location!.OriginalString);
        Assert.Contains("The device is connected", await browser.GetStringAsync(accept.Headers.Location!.OriginalString));

        // The device gets its tokens, with the address of the person and how they signed in.
        var tokens = await PostAsync("/connect/token", tokenForm);
        Assert.Equal(HttpStatusCode.OK, tokens.Status);
        var access = OidcKit.Claims(tokens.Body.GetProperty("access_token").GetString()!);
        Assert.Equal(DevAccount.Email, access.GetProperty("email").GetString());
        Assert.Equal(["pwd"], OidcKit.Amr(access));
        Assert.False(string.IsNullOrEmpty(tokens.Body.GetProperty("refresh_token").GetString()));

        // A code works once.
        Assert.Equal(HttpStatusCode.BadRequest, (await PostAsync("/connect/token", tokenForm)).Status);
    }

    [Fact]
    public async Task A_device_the_person_does_not_connect_gets_nothing()
    {
        await OidcKit.RegisterAsync(_site, "kit-tv-no", new { allowSignIn = false, allowDevice = true }, isPublic: true, redirects: []);
        var device = await PostAsync("/connect/device", new() { ["client_id"] = "kit-tv-no", ["scope"] = "openid" });
        var userCode = device.Body.GetProperty("user_code").GetString()!;
        var browser = await _site.AdminAsync();
        var page = await browser.GetStringAsync("/connect/verify?user_code=" + Uri.EscapeDataString(userCode));
        var deny = await browser.PostAsync("/connect/verify?handler=Deny", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = OidcKit.AntiforgeryToken(page),
            ["user_code"] = userCode,
        }));
        Assert.Equal(HttpStatusCode.Redirect, deny.StatusCode);
        var refused = await PostAsync("/connect/token", new()
        {
            ["grant_type"] = "urn:ietf:params:oauth:grant-type:device_code", ["device_code"] = device.Body.GetProperty("device_code").GetString()!, ["client_id"] = "kit-tv-no",
        });
        Assert.Equal("access_denied", refused.Body.GetProperty("error").GetString());

        // An app without the device flow cannot start one.
        await OidcKit.RegisterAsync(_site, "kit-web-only");
        Assert.NotEqual(HttpStatusCode.OK, (await PostAsync("/connect/device", new() { ["client_id"] = "kit-web-only", ["scope"] = "openid" })).Status);
    }

    [Fact]
    public async Task A_native_app_receives_the_sign_in_on_any_loopback_port_and_on_its_own_scheme()
    {
        const string loopback = "http://127.0.0.1/signin";
        const string scheme = "info.schmoldt.kitapp:/signin";
        await OidcKit.RegisterAsync(_site, "kit-native", isPublic: true, redirects: [loopback, scheme]);
        var browser = await _site.AdminAsync();

        // The port the system gave the app this time.
        var (verifier, challenge) = OidcKit.Pkce();
        var withPort = "http://127.0.0.1:53817/signin";
        var code = await OidcKit.CodeAsync(browser, OidcKit.Authorize("kit-native", challenge, redirect: withPort), withPort);
        var tokens = await OidcKit.ExchangeAsync(_site, "kit-native", null, code, verifier, withPort);
        Assert.Equal(DevAccount.Email, OidcKit.Claims(tokens.GetProperty("id_token").GetString()!).GetProperty("email").GetString());

        // The private scheme.
        (verifier, challenge) = OidcKit.Pkce();
        code = await OidcKit.CodeAsync(browser, OidcKit.Authorize("kit-native", challenge, redirect: scheme), scheme);
        Assert.False(string.IsNullOrEmpty(code));

        // Another path or another host is still refused (an error page, not a redirect to it).
        var wrongPath = await browser.GetAsync(OidcKit.Authorize("kit-native", challenge, redirect: "http://127.0.0.1:53817/other"));
        Assert.NotEqual(HttpStatusCode.Redirect, wrongPath.StatusCode);
        var wrongHost = await browser.GetAsync(OidcKit.Authorize("kit-native", challenge, redirect: "http://evil.test:53817/signin"));
        Assert.NotEqual(HttpStatusCode.Redirect, wrongHost.StatusCode);
    }

    [Theory]
    [InlineData("info.schmoldt.matphoto:/oauth", true)]
    [InlineData("info.schmoldt.matphoto://callback", true)]
    [InlineData("http://127.0.0.1/signin", true)]
    [InlineData("com.example.app:/oauth", false)]
    [InlineData("info.schmoldt.:/oauth", false)]
    [InlineData("javascript:alert(1)", false)]
    [InlineData("info.schmoldt.app:/oauth#x", false)]
    public void The_address_of_a_native_app_follows_rfc_8252(string uri, bool valid)
        => Assert.Equal(valid, ClientRules.IsValidRedirectUri(uri));

    [Theory]
    [InlineData("http://127.0.0.1/signin", "http://127.0.0.1:61000/signin", true)]
    [InlineData("http://[::1]/signin", "http://[::1]:61000/signin", true)]
    [InlineData("http://localhost/signin", "http://localhost:61000/signin", true)]
    [InlineData("http://127.0.0.1/signin", "http://127.0.0.1:61000/other", false)]
    [InlineData("http://127.0.0.1/signin", "http://localhost:61000/signin", false)]
    [InlineData("https://app.test/signin", "https://app.test:8443/signin", false)]
    [InlineData("http://127.0.0.1/signin", "https://127.0.0.1:61000/signin", false)]
    public void A_loopback_address_matches_on_any_port_and_nothing_else(string registered, string requested, bool matches)
        => Assert.Equal(matches, ClientRules.LoopbackMatches(registered, requested));

    [Fact]
    public void A_home_page_and_a_back_channel_stay_web_addresses()
    {
        Assert.False(ClientRules.IsValidHomeUrl("info.schmoldt.matphoto:/oauth"));
        var errors = ClientRules.Validate(new ClientInfo
        {
            ClientId = "kit-bc", DisplayName = "x", RedirectUris = ["https://x.test/cb"], BackchannelLogoutUri = "info.schmoldt.x:/logout",
        });
        Assert.Contains("backchannelLogoutUri", errors.Keys);
    }

    private async Task<(HttpStatusCode Status, JsonElement Body)> PostAsync(string url, Dictionary<string, string> form)
    {
        var response = await _site.CreateClient().PostAsync(url, new FormUrlEncodedContent(form));
        var text = await response.Content.ReadAsStringAsync();
        return (response.StatusCode, text.StartsWith('{') ? JsonDocument.Parse(text).RootElement.Clone() : default);
    }
}
