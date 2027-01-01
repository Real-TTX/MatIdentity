using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Web;
using MatIdentity.Core.Entities;
using MatIdentity.Core.Users;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;

namespace MatIdentity.Tests;

/// <summary>What the tests of the sign-in rules, the second step and the devices share: apps through the client API, the code flow, tokens, people.</summary>
public static partial class OidcKit
{
    public const string Redirect = "https://kit.test/signin-oidc";

    public const string Password = "Person-Pass-1";

    /// <summary>Registers an app through the client API (as Mattiverse does); its secret (null for a public app).</summary>
    public static async Task<string?> RegisterAsync(IdentityFactory site, string id, object? extra = null, bool isPublic = false, string[]? redirects = null)
    {
        var body = JsonSerializer.SerializeToNode(new { displayName = id, allowSignIn = true, isPublic, redirectUris = redirects ?? [Redirect], managedBy = "tests" })!.AsObject();
        if (extra is not null)
        {
            foreach (var (key, value) in JsonSerializer.SerializeToNode(extra)!.AsObject())
            {
                body[key] = value?.DeepClone();
            }
        }

        var response = await site.Api().PutAsJsonAsync($"/api/v1/clients/{id}", body);
        var text = await response.Content.ReadAsStringAsync();
        Assert.True(response.IsSuccessStatusCode, text);
        using var doc = JsonDocument.Parse(text);
        return doc.RootElement.TryGetProperty("clientSecret", out var secret) ? secret.GetString() : null;
    }

    public static async Task<User> PersonAsync(WebApplicationFactory<Program> site, string username, string? email = null)
    {
        using var scope = site.Services.CreateScope();
        return await scope.ServiceProvider.GetRequiredService<UserService>().CreateAsync(username, username, email ?? username + "@example.test", Password, UserRole.User);
    }

    public static (string Verifier, string Challenge) Pkce()
    {
        var verifier = Base64Url(RandomNumberGenerator.GetBytes(32));
        return (verifier, Base64Url(SHA256.HashData(Encoding.ASCII.GetBytes(verifier))));
    }

    public static string Authorize(string clientId, string challenge, string extra = "", string redirect = Redirect)
        => $"/connect/authorize?client_id={clientId}&response_type=code&scope={Uri.EscapeDataString("openid profile email roles offline_access")}" +
           $"&redirect_uri={Uri.EscapeDataString(redirect)}&code_challenge={challenge}&code_challenge_method=S256&state=xyz{extra}";

    /// <summary>The code an authorize address gives back to the app (the browser is signed in).</summary>
    public static async Task<string> CodeAsync(HttpClient browser, string authorize, string redirect = Redirect)
    {
        var response = await browser.GetAsync(authorize);
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        var location = response.Headers.Location!;
        Assert.StartsWith(redirect, location.OriginalString);
        return HttpUtility.ParseQueryString(location.Query)["code"]!;
    }

    public static Task<JsonElement> ExchangeAsync(IdentityFactory site, string clientId, string? secret, string code, string verifier, string redirect = Redirect)
    {
        var form = new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = code,
            ["redirect_uri"] = redirect,
            ["client_id"] = clientId,
            ["code_verifier"] = verifier,
        };
        if (secret is not null)
        {
            form["client_secret"] = secret;
        }

        return PostTokenAsync(site, form);
    }

    public static async Task<JsonElement> PostTokenAsync(IdentityFactory site, Dictionary<string, string> form)
    {
        var response = await site.CreateClient().PostAsync("/connect/token", new FormUrlEncodedContent(form));
        var text = await response.Content.ReadAsStringAsync();
        Assert.True(response.IsSuccessStatusCode, text);
        return JsonDocument.Parse(text).RootElement.Clone();
    }

    /// <summary>The payload of a JWT (not checked: the tests only read what is in it).</summary>
    public static JsonElement Claims(string jwt)
    {
        var part = jwt.Split('.')[1].Replace('-', '+').Replace('_', '/');
        part = part.PadRight(part.Length + ((4 - (part.Length % 4)) % 4), '=');
        return JsonDocument.Parse(Convert.FromBase64String(part)).RootElement.Clone();
    }

    /// <summary>The values of the claim <c>amr</c> (a list, or one value).</summary>
    public static string[] Amr(JsonElement claims)
        => !claims.TryGetProperty("amr", out var amr) ? []
            : amr.ValueKind == JsonValueKind.Array ? amr.EnumerateArray().Select(a => a.GetString()!).ToArray() : [amr.GetString()!];

    public static string Base64Url(byte[] bytes) => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    public static string AntiforgeryToken(string html) => TokenRegex().Match(html).Groups[1].Value;

    /// <summary>Posts the code of the second step on <paramref name="page"/>; the status and where it goes.</summary>
    public static async Task<(HttpStatusCode Status, string? Location)> PostCodeAsync(HttpClient browser, string page, string code)
    {
        var form = await browser.GetStringAsync(page);
        var response = await browser.PostAsync(page, new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = AntiforgeryToken(form),
            ["Code"] = code,
        }));
        return (response.StatusCode, response.Headers.Location?.OriginalString);
    }

    [GeneratedRegex(@"name=""__RequestVerificationToken"" type=""hidden"" value=""([^""]+)""")]
    private static partial Regex TokenRegex();
}
