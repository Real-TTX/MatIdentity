using System.Security.Cryptography;
using System.Text;
using Fido2NetLib;
using Fido2NetLib.Objects;
using MatIdentity.Core.Activity;
using MatIdentity.Core.Auth;
using MatIdentity.Core.Configuration;
using MatIdentity.Core.Entities;
using MatIdentity.Core.Users;
using MatPlatform;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.Extensions.Caching.Memory;

namespace MatIdentity.Web.Infrastructure;

/// <summary>
/// Passkeys (WebAuthn) through Fido2NetLib: adding one to the account, signing in with one alone (a discoverable credential, no user name, no password),
/// and using one as the second step after the password. The browser part is <c>wwwroot/js/matidentity.js</c>. The options of a ceremony are kept on the
/// server for two minutes under a random id, so the challenge cannot be chosen by the browser. User verification (fingerprint, face, PIN) is required for a
/// passkey: a passkey alone is two factors. A <b>security key</b> (<c>kind: "security-key"</c>) is only the second step after the password: not resident (it takes
/// no place on the key), user verification preferred, so a FIDO U2F key or one without a PIN works too; it never signs in alone.
/// <code>
/// POST /api/passkeys/register/options   (signed in)  { kind: "passkey" | "security-key" } -> { id, options }
/// POST /api/passkeys/register           (signed in)  { id, name, response }      -> { recoveryCodes? } (the first second step: the codes, shown once)
/// POST /api/passkeys/signin/options                  { mode: "passkey" | "second-step" } -> { id, options }
/// POST /api/passkeys/signin                          { id, response, returnUrl }  -> { redirect }
/// </code>
/// </summary>
public static class PasskeyEndpoints
{
    private static readonly TimeSpan CeremonyLifetime = TimeSpan.FromMinutes(2);

    public static void MapPasskeyEndpoints(this WebApplication app)
    {
        var group = app.MapGroup("/api/passkeys").DisableAntiforgery().RequireRateLimiting(RateLimits.SignIn);
        // At an IP address the browser refuses every ceremony with words of its own: say it before one starts.
        group.AddEndpointFilter((context, next) => PasskeyAddress.HasName(context.HttpContext.Request)
            ? next(context)
            : ValueTask.FromResult<object?>(Problem(PasskeyAddress.NeedsName)));
        group.MapPost("/register/options", RegisterOptionsAsync).RequireAuthorization();
        group.MapPost("/register", RegisterAsync).RequireAuthorization();
        group.MapPost("/signin/options", SignInOptionsAsync).AllowAnonymous();
        group.MapPost("/signin", SignInAsync).AllowAnonymous();
    }

    private static async Task<IResult> RegisterOptionsAsync(HttpContext http, IAntiforgery antiforgery, RegisterOptionsBody? body, UserService users, PasskeyService passkeys, IMemoryCache cache)
    {
        if (!await ValidAntiforgeryAsync(http, antiforgery) || http.User.GetUserId() is not { } id || await users.GetAsync(id, http.RequestAborted) is not { } user)
        {
            return Results.BadRequest();
        }

        var securityKey = body?.Kind == SecurityKeyKind;
        var existing = await passkeys.CredentialIdsAsync(user.Id, http.RequestAborted);
        var options = (await CreateFido2Async(http)).RequestNewCredential(new RequestNewCredentialParams
        {
            User = new Fido2User { Id = Encoding.UTF8.GetBytes(user.Subject), Name = user.Email ?? user.Login, DisplayName = user.DisplayName },
            ExcludeCredentials = existing.Select(c => new PublicKeyCredentialDescriptor(B64.Decode(c))).ToList(),
            AuthenticatorSelection = securityKey
                ? new AuthenticatorSelection
                {
                    // Only the second step: no place on the key, a key without a PIN (or a plain U2F key) works, and the PIN when it has one.
                    ResidentKey = ResidentKeyRequirement.Discouraged,
                    UserVerification = UserVerificationRequirement.Preferred,
                }
                : new AuthenticatorSelection
                {
                    ResidentKey = ResidentKeyRequirement.Required,
                    UserVerification = UserVerificationRequirement.Required,
                },
            AttestationPreference = AttestationConveyancePreference.None,
        });

        var ceremony = Remember(cache, securityKey ? "register-key" : "register", user.Id, options.ToJson());
        return Results.Content($"{{\"id\":\"{ceremony}\",\"options\":{options.ToJson()}}}", "application/json");
    }

    private static async Task<IResult> RegisterAsync(HttpContext http, IAntiforgery antiforgery, RegisterBody body, UserService users, PasskeyService passkeys, TwoFactorService twoFactor,
        IMemoryCache cache)
    {
        if (!await ValidAntiforgeryAsync(http, antiforgery) || http.User.GetUserId() is not { } id || await users.GetAsync(id, http.RequestAborted) is not { } user)
        {
            return Problem("The request was too old or not yours. Try again.");
        }

        var securityKey = false;
        if (Recall(cache, "register", body.Id) is not { UserId: var owner, Json: var json })
        {
            securityKey = true;
            (owner, json) = Recall(cache, "register-key", body.Id) ?? (0, string.Empty);
        }

        if (owner != user.Id || json.Length == 0)
        {
            return Problem("The request was too old or not yours. Try again.");
        }

        if (!PasskeyFrames.MadeAt(OwnOrigin(http), body.Response.Response.ClientDataJson))
        {
            return Problem(OtherAddress);
        }

        try
        {
            var credential = await (await CreateFido2Async(http)).MakeNewCredentialAsync(new MakeNewCredentialParams
            {
                AttestationResponse = body.Response,
                OriginalOptions = CredentialCreateOptions.FromJson(json),
                IsCredentialIdUniqueToUserCallback = async (args, ct) => !await passkeys.ExistsAsync(B64.Encode(args.CredentialId), ct),
            }, http.RequestAborted);

            var first = !await twoFactor.NeedsSecondStepAsync(user, http.RequestAborted);
            await passkeys.AddAsync(user.Id, B64.Encode(credential.Id), credential.PublicKey, credential.SignCount, credential.AaGuid,
                string.IsNullOrWhiteSpace(body.Name) ? MatIdentity.Web.Support.Format.Browser(http.Request.Headers.UserAgent) : body.Name.Trim()[..Math.Min(100, body.Name.Trim().Length)],
                securityKey, http.RequestAborted);

            // The first second step of the person: the sign-in they are in now counts as one with two factors, and they get their recovery codes (shown once).
            if (first)
            {
                await SignInFlow.RenewCookieAsync(http, user, [SignInFlow.Amr.HardwareKey]);
                if (TwoFactorService.RecoveryCodesLeft(user) == 0)
                {
                    return Results.Json(new { recoveryCodes = await twoFactor.RenewRecoveryCodesAsync(user.Id, http.RequestAborted) });
                }
            }

            return Results.Json(new { });
        }
        catch (Fido2VerificationException ex)
        {
            return Problem("The passkey could not be checked: " + ex.Message);
        }
    }

    private static async Task<IResult> SignInOptionsAsync(HttpContext http, SignInOptionsBody body, PasskeyService passkeys, IMemoryCache cache)
    {
        long? userId = null;
        var allowed = new List<PublicKeyCredentialDescriptor>();
        if (body.Mode == "second-step")
        {
            // After the password: only the passkeys of that person.
            if (await SignInFlow.PendingAsync(http) is not { } pending)
            {
                return Problem("Sign in with your password first.");
            }

            userId = pending.UserId;
            var ids = await passkeys.CredentialIdsAsync(pending.UserId, http.RequestAborted);
            allowed.AddRange(ids.Select(c => new PublicKeyCredentialDescriptor(B64.Decode(c))));
        }

        // Passkey alone: no list, the device offers the passkeys it has for this site; it has to verify the person. As the second step a key only has to be
        // there (a security key without a PIN, a U2F key): the password was the first factor.
        var options = (await CreateFido2Async(http)).GetAssertionOptions(new GetAssertionOptionsParams
        {
            AllowedCredentials = allowed,
            UserVerification = userId is null ? UserVerificationRequirement.Required : UserVerificationRequirement.Preferred,
        });

        var ceremony = Remember(cache, "signin", userId ?? 0, options.ToJson());
        return Results.Content($"{{\"id\":\"{ceremony}\",\"options\":{options.ToJson()}}}", "application/json");
    }

    private static async Task<IResult> SignInAsync(HttpContext http, SignInBody body, PasskeyService passkeys, IMemoryCache cache, ActivityService activity)
    {
        if (Recall(cache, "signin", body.Id) is not { UserId: var expectedUser, Json: var json })
        {
            return Problem("The request was too old. Try again.");
        }

        var credentialId = B64.Encode(body.Response.RawId);
        var passkey = await passkeys.FindAsync(credentialId, http.RequestAborted);
        var ip = http.Connection.RemoteIpAddress?.ToString();
        if (passkey?.User is not { IsActive: true } user || (expectedUser != 0 && user.Id != expectedUser))
        {
            await activity.WriteAsync(ActivityKind.SignInFailed, ipAddress: ip, detail: "Unknown passkey", ct: http.RequestAborted);
            return Problem("This passkey is not known here.");
        }

        // A security key is never the only factor, also when the key keeps it like a passkey.
        if (expectedUser == 0 && passkey.IsSecurityKey)
        {
            await activity.WriteAsync(ActivityKind.SignInFailed, user, ipAddress: ip, detail: "Security key without the password", ct: http.RequestAborted);
            return Problem("This is a security key: sign in with your password first, then use the key.");
        }

        if (!PasskeyFrames.MadeAt(OwnOrigin(http), body.Response.Response.ClientDataJson))
        {
            await activity.WriteAsync(ActivityKind.SignInFailed, user, ipAddress: ip, detail: "Passkey refused", ct: http.RequestAborted);
            return Problem(OtherAddress);
        }

        try
        {
            var result = await (await CreateFido2Async(http)).MakeAssertionAsync(new MakeAssertionParams
            {
                AssertionResponse = body.Response,
                OriginalOptions = AssertionOptions.FromJson(json),
                StoredPublicKey = passkey.PublicKey,
                StoredSignatureCounter = (uint)passkey.SignCount,
                IsUserHandleOwnerOfCredentialIdCallback = (args, _) => Task.FromResult(args.UserHandle is null || CryptographicOperations.FixedTimeEquals(args.UserHandle, Encoding.UTF8.GetBytes(user.Subject))),
            }, http.RequestAborted);

            await passkeys.UsedAsync(passkey.Id, result.SignCount, http.RequestAborted);
        }
        catch (Fido2VerificationException ex)
        {
            await activity.WriteAsync(ActivityKind.SignInFailed, user, ipAddress: ip, detail: "Passkey refused", ct: http.RequestAborted);
            return Problem("The passkey could not be checked: " + ex.Message);
        }

        var pendingStep = expectedUser == 0 ? null : await SignInFlow.PendingAsync(http);
        var remember = pendingStep?.Remember != false;
        // A passkey alone: a key and the verified person (two factors itself). After the first step: that step and a key.
        IEnumerable<string> amr = pendingStep is null
            ? [SignInFlow.Amr.HardwareKey, SignInFlow.Amr.User]
            : pendingStep.Amr.Append(SignInFlow.Amr.HardwareKey);
        await SignInFlow.CompleteAsync(http, user, remember,
            expectedUser == 0 ? "with a passkey" : passkey.IsSecurityKey ? "with the password and a security key" : "with the password and a passkey", amr);
        // Without a request to go back to, a branded sign-in goes on to its app (SignInBranding).
        await SignInBranding.ResolveAsync(http);
        return Results.Json(new { redirect = SignInBranding.ContinueTo(http, LocalUrl.OrHome(body.ReturnUrl)) });
    }

    /// <summary>The relying party is the address the browser sees (behind the proxy: its host), so a passkey belongs to the public name of MatIdentity (never an IP address: <see cref="PasskeyAddress"/>).
    /// In a window of an app that may frame MatIdentity (<c>MAT_FRAME_ANCESTORS</c>, MatOS) the browser says so (<c>crossOrigin</c>) and names the page around it
    /// (<c>topOrigin</c>), which the library looks up in <c>Origins</c>: those origins are in there for that, and <see cref="PasskeyFrames.MadeAt"/> holds the
    /// passkey itself to the own origin. Without the variable a passkey from a frame is refused.</summary>
    private static async Task<Fido2> CreateFido2Async(HttpContext http)
    {
        var name = (await http.RequestServices.GetRequiredService<SystemConfigService>().GetAsync(http.RequestAborted)).InstanceName;
        var frames = MatFrameAncestors.From(http.RequestServices.GetRequiredService<IConfiguration>());
        return new Fido2(new Fido2Configuration
        {
            RPID = http.Request.Host.Host,
            RPName = name,
            Origins = new HashSet<string>(frames) { OwnOrigin(http) },
            AllowCrossOriginRequests = frames.Count > 0,
            TimestampDriftTolerance = 300_000,
        });
    }

    private const string OtherAddress = "The passkey was used at another address. Open the sign-in again and try once more.";

    private static string OwnOrigin(HttpContext http) => $"{http.Request.Scheme}://{http.Request.Host}";

    private static string Remember(IMemoryCache cache, string kind, long userId, string json)
    {
        var id = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
        cache.Set($"passkey:{kind}:{id}", (userId, json), CeremonyLifetime);
        return id;
    }

    /// <summary>The options of a ceremony, once (a second try with the same id finds nothing).</summary>
    private static (long UserId, string Json)? Recall(IMemoryCache cache, string kind, string? id)
    {
        if (string.IsNullOrEmpty(id) || !cache.TryGetValue($"passkey:{kind}:{id}", out (long, string) value))
        {
            return null;
        }

        cache.Remove($"passkey:{kind}:{id}");
        return value;
    }

    private static async Task<bool> ValidAntiforgeryAsync(HttpContext http, IAntiforgery antiforgery)
    {
        try
        {
            await antiforgery.ValidateRequestAsync(http);
            return true;
        }
        catch (AntiforgeryValidationException)
        {
            return false;
        }
    }

    /// <summary>Base64url without padding, as WebAuthn names credentials.</summary>
    private static class B64
    {
        public static string Encode(byte[] bytes) => System.Buffers.Text.Base64Url.EncodeToString(bytes);

        public static byte[] Decode(string text) => System.Buffers.Text.Base64Url.DecodeFromChars(text);
    }

    private static IResult Problem(string message) => Results.Json(new { error = message }, statusCode: StatusCodes.Status400BadRequest);

    /// <summary>The <c>kind</c> of a key that is only the second step.</summary>
    public const string SecurityKeyKind = "security-key";

    public sealed record RegisterOptionsBody(string? Kind);

    public sealed record RegisterBody(string? Id, string? Name, AuthenticatorAttestationRawResponse Response);

    public sealed record SignInOptionsBody(string? Mode);

    public sealed record SignInBody(string? Id, AuthenticatorAssertionRawResponse Response, string? ReturnUrl);
}
