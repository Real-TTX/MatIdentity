using System.Formats.Cbor;
using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using MatIdentity.Core.Access;
using MatIdentity.Core.Auth;
using MatIdentity.Core.Configuration;
using MatIdentity.Core.Entities;
using MatIdentity.Core.Security;
using MatIdentity.Core.Users;
using Microsoft.Extensions.DependencyInjection;

namespace MatIdentity.Tests;

/// <summary>
/// The second step: required for everybody, for administrators, by a group or by an app (set up at the sign-in, asked for again when a sign-in had none), a security
/// key as the second step only (no PIN needed, never alone), recovery codes for any kind, and how a sign-in went in the tokens (<c>amr</c>, <c>acr</c>, <c>auth_time</c>),
/// with <c>acr_values=mfa</c> and <c>max_age</c> of the apps.
/// </summary>
[Collection(TestCollection.Name)]
public sealed class MfaTests
{
    private readonly IdentityFactory _site;

    public MfaTests(IdentityFactory site)
    {
        _site = site;
    }

    [Fact]
    public async Task A_password_sign_in_says_pwd_and_one_with_the_app_code_says_otp_and_mfa()
    {
        var secret = await OidcKit.RegisterAsync(_site, "kit-amr");
        await OidcKit.PersonAsync(_site, "amr-paul");
        var (verifier, challenge) = OidcKit.Pkce();
        var browser = _site.Browser();
        var login = (await browser.GetAsync(OidcKit.Authorize("kit-amr", challenge))).Headers.Location!.OriginalString;
        var back = await IdentityFactory.SignInAsync(browser, login, "amr-paul", OidcKit.Password);
        await GrantAsync("kit-amr", "amr-paul");
        var tokens = await OidcKit.ExchangeAsync(_site, "kit-amr", secret, await OidcKit.CodeAsync(browser, back), verifier);
        var id = OidcKit.Claims(tokens.GetProperty("id_token").GetString()!);
        Assert.Equal(["pwd"], OidcKit.Amr(id));
        Assert.Equal("pwd", id.GetProperty("acr").GetString());
        Assert.True(id.GetProperty("auth_time").GetInt64() > 0);
        var access = OidcKit.Claims(tokens.GetProperty("access_token").GetString()!);
        Assert.Equal(["pwd"], OidcKit.Amr(access));

        // The renewal keeps how the person signed in.
        var renewed = await OidcKit.PostTokenAsync(_site, new()
        {
            ["grant_type"] = "refresh_token", ["refresh_token"] = tokens.GetProperty("refresh_token").GetString()!, ["client_id"] = "kit-amr", ["client_secret"] = secret!,
        });
        Assert.Equal(["pwd"], OidcKit.Amr(OidcKit.Claims(renewed.GetProperty("access_token").GetString()!)));

        // With the authenticator app.
        var (user, totp) = await PersonWithAppAsync("amr-anna");
        await GrantAsync("kit-amr", "amr-anna");
        var other = _site.Browser();
        (verifier, challenge) = OidcKit.Pkce();
        login = (await other.GetAsync(OidcKit.Authorize("kit-amr", challenge))).Headers.Location!.OriginalString;
        var second = await IdentityFactory.SignInAsync(other, login, user.Email!, OidcKit.Password);
        Assert.StartsWith("/Account/TwoFactor", second);
        var (status, location) = await OidcKit.PostCodeAsync(other, second, Totp.Code(totp, Totp.StepOf(DateTimeOffset.UtcNow)));
        Assert.Equal(HttpStatusCode.Redirect, status);
        tokens = await OidcKit.ExchangeAsync(_site, "kit-amr", secret, await OidcKit.CodeAsync(other, location!), verifier);
        id = OidcKit.Claims(tokens.GetProperty("id_token").GetString()!);
        Assert.Equal(["mfa", "otp", "pwd"], OidcKit.Amr(id).Order());
        Assert.Equal("mfa", id.GetProperty("acr").GetString());
    }

    [Fact]
    public async Task An_app_that_asks_for_mfa_gets_the_second_step_of_a_person_signed_in_with_the_password()
    {
        var secret = await OidcKit.RegisterAsync(_site, "kit-acr");
        await OidcKit.PersonAsync(_site, "step-up-sam");
        await GrantAsync("kit-acr", "step-up-sam");
        var browser = _site.Browser();
        Assert.Equal("/", await IdentityFactory.SignInAsync(browser, "/Account/Login", "step-up-sam", OidcKit.Password));

        // The authenticator app comes later (not through this browser): the session here was the password alone.
        string totp;
        using (var scope = _site.Services.CreateScope())
        {
            var users = scope.ServiceProvider.GetRequiredService<UserService>();
            var twoFactor = scope.ServiceProvider.GetRequiredService<TwoFactorService>();
            var user = (await users.GetByUsernameAsync("step-up-sam"))!;
            totp = await twoFactor.BeginSetupAsync(user.Id);
            Assert.NotNull(await twoFactor.ConfirmSetupAsync(user.Id, Totp.Code(totp, Totp.StepOf(DateTimeOffset.UtcNow) - 1)));
        }

        // Without acr_values the single sign-on goes on as it was; prompt=none with acr_values=mfa cannot ask, so it says so.
        var (verifier, challenge) = OidcKit.Pkce();
        Assert.StartsWith(OidcKit.Redirect, (await browser.GetAsync(OidcKit.Authorize("kit-acr", challenge))).Headers.Location!.OriginalString);
        var none = (await browser.GetAsync(OidcKit.Authorize("kit-acr", challenge, "&acr_values=mfa&prompt=none"))).Headers.Location!.OriginalString;
        Assert.Contains("error=interaction_required", none);

        // acr_values=mfa: the second step now, then back to the app with mfa.
        var stepUp = (await browser.GetAsync(OidcKit.Authorize("kit-acr", challenge, "&acr_values=mfa"))).Headers.Location!.OriginalString;
        Assert.StartsWith("/Account/TwoFactor", stepUp);
        var (status, back) = await OidcKit.PostCodeAsync(browser, stepUp, Totp.Code(totp, Totp.StepOf(DateTimeOffset.UtcNow)));
        Assert.Equal(HttpStatusCode.Redirect, status);
        var tokens = await OidcKit.ExchangeAsync(_site, "kit-acr", secret, await OidcKit.CodeAsync(browser, back!), verifier);
        var id = OidcKit.Claims(tokens.GetProperty("id_token").GetString()!);
        Assert.Equal("mfa", id.GetProperty("acr").GetString());
        Assert.Contains("otp", OidcKit.Amr(id));

        // max_age=0: the sign-in is too old for the app, the form comes again.
        var aged = (await browser.GetAsync(OidcKit.Authorize("kit-acr", challenge, "&max_age=0"))).Headers.Location!.OriginalString;
        Assert.StartsWith("/Account/Login", aged);
        Assert.Contains("force=true", aged);
        Assert.DoesNotContain("max_age", Uri.UnescapeDataString(aged));
    }

    [Fact]
    public async Task A_required_second_step_is_set_up_at_the_sign_in_for_everybody_a_group_or_an_app()
    {
        await OidcKit.RegisterAsync(_site, "kit-must");
        var person = await OidcKit.PersonAsync(_site, "must-mia");
        await GrantAsync("kit-must", "must-mia");

        // Nothing required: the pages open.
        var browser = _site.Browser();
        await IdentityFactory.SignInAsync(browser, "/Account/Login", "must-mia", OidcKit.Password);
        Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync("/")).StatusCode);

        // The app asks for it: its sign-in sends the person to set one up, MatIdentity's own pages stay open.
        await _site.Api().PutAsJsonAsync("/api/v1/clients/kit-must", new { requireMfa = true, managedBy = "tests" });
        var (_, challenge) = OidcKit.Pkce();
        var enrol = (await browser.GetAsync(OidcKit.Authorize("kit-must", challenge))).Headers.Location!.OriginalString;
        Assert.StartsWith("/Account/Security?required=true", enrol);
        Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync("/")).StatusCode);
        await _site.Api().PutAsJsonAsync("/api/v1/clients/kit-must", new { requireMfa = false, managedBy = "tests" });

        // A group asks for it: every page sends the member there.
        long groupId;
        using (var scope = _site.Services.CreateScope())
        {
            var group = await scope.ServiceProvider.GetRequiredService<GroupService>().SaveAsync(null, "Must MFA", null, [person.Id], requireMfa: true);
            groupId = group.Id;
        }

        var held = await browser.GetAsync("/");
        Assert.Equal(HttpStatusCode.Redirect, held.StatusCode);
        Assert.StartsWith("/Account/Security?required=true", held.Headers.Location!.OriginalString);
        var page = await browser.GetStringAsync("/Account/Security?required=true");
        Assert.Contains("A second step is required.", page);
        Assert.Contains("data-passkey-register=\"security-key\"", page);
        using (var scope = _site.Services.CreateScope())
        {
            await scope.ServiceProvider.GetRequiredService<GroupService>().SaveAsync(groupId, "Must MFA", null, [person.Id], requireMfa: false);
        }

        Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync("/")).StatusCode);

        // The setting "for everybody" (and back): the authenticator app set up on the page lets the person on at once (that sign-in counts as one with two factors).
        await SetMfaScopeAsync(MfaScope.Everyone);
        try
        {
            Assert.Equal(HttpStatusCode.Redirect, (await browser.GetAsync("/")).StatusCode);
            var begin = await IdentityFactory.PostFormAsync(browser, "/Account/Security?required=true", new() { ["Required"] = "true", ["ReturnUrl"] = "/" }, "/Account/Security?handler=Begin");
            var setup = await browser.GetStringAsync(begin.Headers.Location!.OriginalString);
            var key = System.Text.RegularExpressions.Regex.Match(setup, @"<span class=""mat-mono"">([A-Z2-7 ]+)</span>").Groups[1].Value.Replace(" ", string.Empty);
            var confirm = await browser.PostAsync("/Account/Security?handler=Confirm", new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["__RequestVerificationToken"] = OidcKit.AntiforgeryToken(setup),
                ["code"] = Totp.Code(key, Totp.StepOf(DateTimeOffset.UtcNow)),
                ["Required"] = "true",
                ["ReturnUrl"] = "/",
            }));
            Assert.Contains("Your recovery codes", await confirm.Content.ReadAsStringAsync());
            Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync("/")).StatusCode);

            // The administrators too: the development account (no second step) is held.
            var admin = await _site.AdminAsync();
            Assert.Equal(HttpStatusCode.Redirect, (await admin.GetAsync("/Users")).StatusCode);
        }
        finally
        {
            await SetMfaScopeAsync(MfaScope.Off);
        }

        await SetMfaScopeAsync(MfaScope.Admins);
        try
        {
            var admin = await _site.AdminAsync();
            Assert.Equal(HttpStatusCode.Redirect, (await admin.GetAsync("/Users")).StatusCode);
            var plain = await OidcKit.PersonAsync(_site, "plain-pia");
            var people = _site.Browser();
            await IdentityFactory.SignInAsync(people, "/Account/Login", "plain-pia", OidcKit.Password);
            Assert.Equal(HttpStatusCode.OK, (await people.GetAsync("/")).StatusCode);
        }
        finally
        {
            await SetMfaScopeAsync(MfaScope.Off);
        }
    }

    [Fact]
    public async Task A_security_key_is_the_second_step_without_a_pin_and_never_signs_in_alone()
    {
        var person = await OidcKit.PersonAsync(_site, "key-kai");
        var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var credentialId = RandomNumberGenerator.GetBytes(32);
        using (var scope = _site.Services.CreateScope())
        {
            await scope.ServiceProvider.GetRequiredService<PasskeyService>().AddAsync(person.Id, OidcKit.Base64Url(credentialId), CosePublicKey(key), 0, Guid.Empty, "YubiKey", isSecurityKey: true);
        }

        // A security key alone is a second step: after the password it is asked for.
        var other = _site.Browser();
        var next = await IdentityFactory.SignInAsync(other, "/Account/Login", "key-kai", OidcKit.Password);
        Assert.StartsWith("/Account/TwoFactor", next);
        Assert.Contains("Use a security key or passkey", await other.GetStringAsync(next));

        // As the second step: only this person's keys, user verification preferred (a key without a PIN answers without it).
        var options = await PostJsonAsync(other, "/api/passkeys/signin/options", new { mode = "second-step" });
        Assert.Equal("preferred", options.GetProperty("options").GetProperty("userVerification").GetString());
        Assert.Equal(OidcKit.Base64Url(credentialId), options.GetProperty("options").GetProperty("allowCredentials")[0].GetProperty("id").GetString());
        var assertion = Assertion(key, credentialId, options.GetProperty("options").GetProperty("challenge").GetString()!, userVerified: false);
        var signedIn = await PostJsonAsync(other, "/api/passkeys/signin", new { id = options.GetProperty("id").GetString(), response = assertion, returnUrl = "/" });
        Assert.Equal("/", signedIn.GetProperty("redirect").GetString());
        Assert.Equal(HttpStatusCode.OK, (await other.GetAsync("/Account/Profile")).StatusCode);

        // Alone (no password first): refused, also when the key answers like a passkey.
        var alone = _site.Browser();
        var passkeyOptions = await PostJsonAsync(alone, "/api/passkeys/signin/options", new { mode = "passkey" });
        Assert.Equal("required", passkeyOptions.GetProperty("options").GetProperty("userVerification").GetString());
        var refused = await alone.PostAsJsonAsync("/api/passkeys/signin", new
        {
            id = passkeyOptions.GetProperty("id").GetString(),
            response = Assertion(key, credentialId, passkeyOptions.GetProperty("options").GetProperty("challenge").GetString()!, userVerified: true),
            returnUrl = "/",
        });
        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Contains("security key", await refused.Content.ReadAsStringAsync());

        // The options of a new key, and recovery codes without an authenticator app.
        var registerOptions = await PostJsonAsync(other, "/api/passkeys/register/options", new { kind = "security-key" }, antiforgeryFrom: "/Account/Security");
        var selection = registerOptions.GetProperty("options").GetProperty("authenticatorSelection");
        Assert.Equal("discouraged", selection.GetProperty("residentKey").GetString());
        Assert.Equal("preferred", selection.GetProperty("userVerification").GetString());
        var security = await other.GetStringAsync("/Account/Security");
        Assert.Contains("YubiKey", security);
        Assert.Contains("Recovery codes", security);
        var codes = await IdentityFactory.PostFormAsync(other, "/Account/Security", new() { ["password"] = OidcKit.Password }, "/Account/Security?handler=RenewCodes");
        Assert.Contains("Your recovery codes", await codes.Content.ReadAsStringAsync());
    }

    // ---- helpers ---------------------------------------------------------------------------------------------------------------------

    private async Task GrantAsync(string clientId, string username)
    {
        using var scope = _site.Services.CreateScope();
        var user = (await scope.ServiceProvider.GetRequiredService<UserService>().GetByUsernameAsync(username))!;
        await scope.ServiceProvider.GetRequiredService<PermissionService>().SaveGrantAsync(clientId, user.Id, null, null, null);
    }

    private async Task<(User User, string Secret)> PersonWithAppAsync(string username)
    {
        var user = await OidcKit.PersonAsync(_site, username);
        using var scope = _site.Services.CreateScope();
        var twoFactor = scope.ServiceProvider.GetRequiredService<TwoFactorService>();
        var secret = await twoFactor.BeginSetupAsync(user.Id);
        Assert.NotNull(await twoFactor.ConfirmSetupAsync(user.Id, Totp.Code(secret, Totp.StepOf(DateTimeOffset.UtcNow) - 1)));
        return (user, secret);
    }

    private async Task SetMfaScopeAsync(MfaScope scope)
    {
        using var services = _site.Services.CreateScope();
        var config = services.ServiceProvider.GetRequiredService<SystemConfigService>();
        var settings = await config.GetAsync();
        settings.MfaRequired = scope;
        Assert.Empty(await config.SaveAsync(settings));
    }

    private static async Task<JsonElement> PostJsonAsync(HttpClient browser, string url, object body, string? antiforgeryFrom = null)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, url) { Content = JsonContent.Create(body) };
        if (antiforgeryFrom is not null)
        {
            request.Headers.Add("RequestVerificationToken", OidcKit.AntiforgeryToken(await browser.GetStringAsync(antiforgeryFrom)));
        }

        var response = await browser.SendAsync(request);
        var text = await response.Content.ReadAsStringAsync();
        Assert.True(response.IsSuccessStatusCode, text);
        return JsonDocument.Parse(text).RootElement.Clone();
    }

    /// <summary>The public key of <paramref name="key"/> as COSE (EC2, P-256, ES256), as an authenticator gives it.</summary>
    internal static byte[] CosePublicKey(ECDsa key)
    {
        var parameters = key.ExportParameters(false);
        var writer = new CborWriter(CborConformanceMode.Ctap2Canonical);
        writer.WriteStartMap(5);
        writer.WriteInt32(1);
        writer.WriteInt32(2);
        writer.WriteInt32(3);
        writer.WriteInt32(-7);
        writer.WriteInt32(-1);
        writer.WriteInt32(1);
        writer.WriteInt32(-2);
        writer.WriteByteString(parameters.Q.X!);
        writer.WriteInt32(-3);
        writer.WriteByteString(parameters.Q.Y!);
        writer.WriteEndMap();
        return writer.Encode();
    }

    /// <summary>What a security key answers to a challenge of the site at http://localhost: present, verified (a PIN) or not; <paramref name="topOrigin"/>: from a frame in that page; <paramref name="count"/>: its counter, 0 for one that does not count (a passkey of a phone).</summary>
    internal static object Assertion(ECDsa key, byte[] credentialId, string challenge, bool userVerified, string origin = "http://localhost", string? topOrigin = null, byte count = 1)
    {
        var clientData = Encoding.UTF8.GetBytes(topOrigin is null
            ? JsonSerializer.Serialize(new { type = "webauthn.get", challenge, origin, crossOrigin = false })
            : JsonSerializer.Serialize(new { type = "webauthn.get", challenge, origin, crossOrigin = true, topOrigin }));
        var flags = (byte)(0x01 | (userVerified ? 0x04 : 0));
        var authenticatorData = SHA256.HashData(Encoding.UTF8.GetBytes("localhost")).Concat(new[] { flags }).Concat(new byte[] { 0, 0, 0, count }).ToArray();
        var signature = key.SignData(authenticatorData.Concat(SHA256.HashData(clientData)).ToArray(), HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        return new
        {
            id = OidcKit.Base64Url(credentialId),
            rawId = OidcKit.Base64Url(credentialId),
            type = "public-key",
            response = new
            {
                authenticatorData = OidcKit.Base64Url(authenticatorData),
                clientDataJSON = OidcKit.Base64Url(clientData),
                signature = OidcKit.Base64Url(signature),
            },
            clientExtensionResults = new { },
        };
    }
}
