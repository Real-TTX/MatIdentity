using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using MatIdentity.Core.Auth;
using MatPlatform;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;

namespace MatIdentity.Tests;

/// <summary>
/// MAT_FRAME_ANCESTORS (MatDesign docs/PLATFORM.md "Shown inside another app"): Mattiverse may show MatIdentity in its window when the variable names it;
/// without it the pages keep the SAMEORIGIN of their forms.
/// </summary>
[Collection(TestCollection.Name)]
public sealed class FrameAncestorsTests(IdentityFactory site)
{
    [Fact]
    public async Task Without_the_variable_the_sign_in_page_cannot_be_framed_by_another_site()
    {
        var response = await site.Browser().GetAsync("/Account/Login");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("SAMEORIGIN", response.Headers.GetValues("X-Frame-Options").Single());
        Assert.False(response.Headers.Contains("Content-Security-Policy"));
    }

    [Fact]
    public async Task With_it_Mattiverse_may_frame_every_answer()
    {
        var data = Path.Combine(Path.GetTempPath(), "matidentity-frames-" + Guid.NewGuid().ToString("N"));
        var before = Environment.GetEnvironmentVariable("MatIdentity__DataPath");
        Environment.SetEnvironmentVariable("MatIdentity__DataPath", data);
        try
        {
            await using var framed = new WebApplicationFactory<Program>().WithWebHostBuilder(b => b
                .UseEnvironment("Development")
                .UseSetting(MatFrameAncestors.Variable, "http://localhost:8030 https://mattiverse.example.com"));
            var browser = framed.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });

            foreach (var path in new[] { "/Account/Login", "/.well-known/openid-configuration", "/" })
            {
                var response = await browser.GetAsync(path);
                Assert.False(response.Headers.Contains("X-Frame-Options"), path);
                Assert.Equal("frame-ancestors 'self' http://localhost:8030 https://mattiverse.example.com", response.Headers.GetValues("Content-Security-Policy").Single());
            }
        }
        finally
        {
            Environment.SetEnvironmentVariable("MatIdentity__DataPath", before);
        }
    }

    [Fact]
    public async Task Without_the_variable_a_passkey_from_a_frame_is_refused()
    {
        var (key, id) = await PasskeyOfAsync(site, "frame-nora");

        Assert.Equal(HttpStatusCode.BadRequest, await SignInAsync(site.Browser(), key, id, "http://localhost", "http://localhost:8030"));
        Assert.Equal(HttpStatusCode.OK, await SignInAsync(site.Browser(), key, id, "http://localhost", null));
    }

    [Fact]
    public async Task With_it_a_passkey_signs_in_from_the_window_of_MatOS_and_from_no_other_page()
    {
        var data = Path.Combine(Path.GetTempPath(), "matidentity-frames-" + Guid.NewGuid().ToString("N"));
        var before = Environment.GetEnvironmentVariable("MatIdentity__DataPath");
        Environment.SetEnvironmentVariable("MatIdentity__DataPath", data);
        try
        {
            await using var framed = new WebApplicationFactory<Program>().WithWebHostBuilder(b => b
                .UseEnvironment("Development")
                .UseSetting(MatFrameAncestors.Variable, "http://localhost:8030 https://mattiverse.example.com"));
            var (key, id) = await PasskeyOfAsync(framed, "frame-mia");
            HttpClient Browser() => framed.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });

            // In the window of MatOS, and at its own address as ever.
            Assert.Equal(HttpStatusCode.OK, await SignInAsync(Browser(), key, id, "http://localhost", "http://localhost:8030"));
            Assert.Equal(HttpStatusCode.OK, await SignInAsync(Browser(), key, id, "http://localhost", "https://mattiverse.example.com"));
            Assert.Equal(HttpStatusCode.OK, await SignInAsync(Browser(), key, id, "http://localhost", null));

            // In a page that may not frame it, and a passkey the page around asked for itself.
            Assert.Equal(HttpStatusCode.BadRequest, await SignInAsync(Browser(), key, id, "http://localhost", "https://evil.example"));
            Assert.Equal(HttpStatusCode.BadRequest, await SignInAsync(Browser(), key, id, "http://localhost:8030", null));
        }
        finally
        {
            Environment.SetEnvironmentVariable("MatIdentity__DataPath", before);
        }
    }

    private static async Task<(ECDsa Key, byte[] Id)> PasskeyOfAsync(WebApplicationFactory<Program> app, string username)
    {
        var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var id = RandomNumberGenerator.GetBytes(32);
        var person = await OidcKit.PersonAsync(app, username);
        using var scope = app.Services.CreateScope();
        await scope.ServiceProvider.GetRequiredService<PasskeyService>().AddAsync(person.Id, OidcKit.Base64Url(id), MfaTests.CosePublicKey(key), 0, Guid.Empty, "Phone", isSecurityKey: false);
        return (key, id);
    }

    private static async Task<HttpStatusCode> SignInAsync(HttpClient browser, ECDsa key, byte[] id, string origin, string? topOrigin)
    {
        var options = await (await browser.PostAsJsonAsync("/api/passkeys/signin/options", new { mode = "passkey" })).Content.ReadFromJsonAsync<JsonElement>();
        var challenge = options.GetProperty("options").GetProperty("challenge").GetString()!;
        var response = MfaTests.Assertion(key, id, challenge, userVerified: true, origin, topOrigin, count: 0);
        return (await browser.PostAsJsonAsync("/api/passkeys/signin", new { id = options.GetProperty("id").GetString(), response, returnUrl = "/" })).StatusCode;
    }
}
