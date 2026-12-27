using MatIdentity.Core.Auth;
using MatIdentity.Core.Configuration;
using MatIdentity.Core.Entities;
using MatIdentity.Core.Security;
using MatIdentity.Core.Users;
using MatIdentity.Web.Controls;
using MatIdentity.Web.Infrastructure;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using QRCoder;

namespace MatIdentity.Web.Pages.Account;

/// <summary>
/// The second step of a person's own sign-in: the authenticator app (set up with a QR code, confirmed with a first code), security keys (only the second step),
/// passkeys (also alone) and the recovery codes (for any of them; shown once, on the page of the POST itself, never stored in plain text). Turning something off
/// asks for the password. A person who has to use a second step and has none is sent here (<see cref="Required"/>) and goes on to <see cref="ReturnUrl"/> once
/// they set one up.
/// </summary>
public class SecurityModel : PageModel
{
    private readonly TwoFactorService _twoFactor;
    private readonly UserService _users;
    private readonly IPasswordHasher _hasher;
    private readonly SystemConfigService _config;
    private readonly PasskeyService _passkeys;
    private readonly MfaPolicyService _mfa;

    public SecurityModel(TwoFactorService twoFactor, UserService users, IPasswordHasher hasher, SystemConfigService config, PasskeyService passkeys, MfaPolicyService mfa)
    {
        _twoFactor = twoFactor;
        _users = users;
        _hasher = hasher;
        _config = config;
        _passkeys = passkeys;
        _mfa = mfa;
    }

    /// <summary>Sent here because a second step is required (the setting, a group or an app) and the person has none yet.</summary>
    [BindProperty(SupportsGet = true)]
    public bool Required { get; set; }

    /// <summary>Where the person was going when they were sent here (a local address), for "Continue" once a second step is set up.</summary>
    [BindProperty(SupportsGet = true)]
    public string? ReturnUrl { get; set; }

    /// <summary><see cref="ReturnUrl"/> when it is an address of this site.</summary>
    public string? LocalReturnUrl => !string.IsNullOrEmpty(ReturnUrl) && Url.IsLocalUrl(ReturnUrl) ? ReturnUrl : null;

    /// <summary>The person has a second step (an authenticator app, a security key or a passkey).</summary>
    public bool HasSecondStep => Me.TotpEnabled || Passkeys.Count > 0;

    /// <summary>The page was opened at an address where browsers make passkeys and security keys (<see cref="PasskeyAddress"/>); else only the authenticator app is offered.</summary>
    public bool PasskeysWork => PasskeyAddress.HasName(Request);

    /// <summary>A second step is required of the person (the setting or a group).</summary>
    public bool MfaRequired { get; private set; }

    /// <summary>The keys that are only the second step.</summary>
    public IEnumerable<Passkey> SecurityKeys => Passkeys.Where(p => p.IsSecurityKey);

    /// <summary>The passkeys (they also sign in alone).</summary>
    public IEnumerable<Passkey> OnlyPasskeys => Passkeys.Where(p => !p.IsSecurityKey);

    public User Me { get; private set; } = default!;

    /// <summary>The secret being set up (the QR code and the text for typing it in), or null.</summary>
    public string? SetupSecret { get; private set; }

    /// <summary>The picture of the QR code as a data address (SVG), or null.</summary>
    public string? SetupQr { get; private set; }

    /// <summary>The recovery codes made by this request, shown once.</summary>
    public IReadOnlyList<string>? NewRecoveryCodes { get; private set; }

    public int RecoveryCodesLeft { get; private set; }

    public IReadOnlyList<Passkey> Passkeys { get; private set; } = [];

    public string? ErrorMessage { get; private set; }

    [TempData] public string? StatusMessage { get; set; }

    public TabBarModel Tabs => ProfileModel.TabsFor("security", BrandId);

    /// <summary>The look of the app whose link opened the page (SignInBranding.AccountBrandAsync; MatOS's tab Security), or null: MatIdentity's own account.</summary>
    public SignInBrand? Brand { get; private set; }

    /// <summary>The client id the links, forms and redirects of the page carry on (<c>?brand=</c>), or null.</summary>
    public string? BrandId => Brand?.ClientId;

    /// <summary>This page with its brand.</summary>
    public string SelfUrl => ProfileModel.AccountUrl("/Account/Security", BrandId);

    /// <summary>Who asks for the code at the sign-in, in the words of the page: the app when its look hides MatIdentity, else MatIdentity.</summary>
    public string SignInName => Brand is { HideIdentity: true } brand ? brand.Name : "MatIdentity";

    public async Task<IActionResult> OnGetAsync(bool setup = false)
    {
        if (!await LoadAsync())
        {
            return Forbid();
        }

        if (setup && !Me.TotpEnabled)
        {
            await ShowSetupAsync(_twoFactor.PendingSecret(Me));
        }

        return Page();
    }

    public async Task<IActionResult> OnPostBeginAsync()
    {
        if (!await LoadAsync() || Me.TotpEnabled)
        {
            return RedirectToPage(new { brand = BrandId });
        }

        await _twoFactor.BeginSetupAsync(Me.Id, HttpContext.RequestAborted);
        return RedirectToPage(new { setup = true, brand = BrandId, required = Required ? true : (bool?)null, returnUrl = LocalReturnUrl });
    }

    public async Task<IActionResult> OnPostConfirmAsync(string? code)
    {
        if (!await LoadAsync())
        {
            return Forbid();
        }

        var first = !HasSecondStep;
        var codes = await _twoFactor.ConfirmSetupAsync(Me.Id, code ?? string.Empty, HttpContext.RequestAborted);
        if (codes is null)
        {
            ErrorMessage = "This code is not right. Scan the QR code again and enter the code the app shows now.";
            await ShowSetupAsync(_twoFactor.PendingSecret(Me));
            return Page();
        }

        // The first second step, confirmed with a code of it: the sign-in the person is in counts as one with two factors (a required second step is there now).
        if (first)
        {
            await SignInFlow.RenewCookieAsync(HttpContext, Me, [SignInFlow.Amr.Otp]);
        }

        await LoadAsync();
        NewRecoveryCodes = codes;
        return Page();
    }

    public async Task<IActionResult> OnPostDisableAsync(string? password)
    {
        if (!await LoadAsync())
        {
            return Forbid();
        }

        if (!_hasher.Verify(password ?? string.Empty, Me.PasswordHash))
        {
            ErrorMessage = "The password is not right; the authenticator app stays on.";
            return Page();
        }

        if (MfaRequired && Passkeys.Count == 0)
        {
            ErrorMessage = PasskeysWork
                ? "A second step is required for you: add a security key or a passkey before you turn the app off."
                : "A second step is required for you: the authenticator app stays on.";
            return Page();
        }

        await _twoFactor.DisableAsync(Me.Id, HttpContext.RequestAborted);
        StatusMessage = "The authenticator app is off.";
        return RedirectToPage(new { brand = BrandId });
    }

    public async Task<IActionResult> OnPostRenewCodesAsync(string? password)
    {
        if (!await LoadAsync())
        {
            return Forbid();
        }

        if (!_hasher.Verify(password ?? string.Empty, Me.PasswordHash))
        {
            ErrorMessage = "The password is not right; the recovery codes stay as they are.";
            return Page();
        }

        if (!HasSecondStep)
        {
            return RedirectToPage(new { brand = BrandId });
        }

        NewRecoveryCodes = await _twoFactor.RenewRecoveryCodesAsync(Me.Id, HttpContext.RequestAborted);
        await LoadAsync();
        return Page();
    }

    public async Task<IActionResult> OnPostDeletePasskeyAsync(long id)
    {
        if (!await LoadAsync())
        {
            return Forbid();
        }

        if (MfaRequired && !Me.TotpEnabled && Passkeys.Count == 1 && Passkeys[0].Id == id)
        {
            ErrorMessage = "A second step is required for you: this is your last one. Add another before you remove it.";
            return Page();
        }

        if (await _passkeys.DeleteAsync(Me.Id, id, HttpContext.RequestAborted) is { } name)
        {
            await _twoFactor.DropRecoveryCodesIfUnusedAsync(Me.Id, HttpContext.RequestAborted);
            StatusMessage = $"\"{name}\" is removed.";
        }

        return RedirectToPage(new { brand = BrandId });
    }

    private async Task ShowSetupAsync(string? secret)
    {
        if (secret is null)
        {
            return;
        }

        SetupSecret = secret;
        // The name the authenticator app shows: the app when its look hides MatIdentity (the person knows only it), else the name of this MatIdentity.
        var issuer = Brand is { HideIdentity: true } brand ? brand.Name : (await _config.GetAsync(HttpContext.RequestAborted)).InstanceName;
        using var generator = new QRCodeGenerator();
        using var data = generator.CreateQrCode(Totp.KeyUri(issuer, Me.Email ?? Me.Login, secret), QRCodeGenerator.ECCLevel.M);
        var svg = new SvgQRCode(data).GetGraphic(6);
        SetupQr = "data:image/svg+xml;base64," + Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(svg));
    }

    /// <summary>The secret in groups of four, easier to type into an app by hand.</summary>
    public static string Grouped(string secret) => string.Join(' ', secret.Chunk(4).Select(c => new string(c)));

    private async Task<bool> LoadAsync()
    {
        Brand = await SignInBranding.AccountBrandAsync(HttpContext);
        if (User.GetUserId() is not { } id || await _users.GetAsync(id, HttpContext.RequestAborted) is not { } user)
        {
            return false;
        }

        Me = user;
        RecoveryCodesLeft = TwoFactorService.RecoveryCodesLeft(user);
        Passkeys = await _passkeys.ListAsync(user.Id, HttpContext.RequestAborted);
        MfaRequired = await _mfa.IsRequiredAsync(user, HttpContext.RequestAborted);
        return true;
    }
}

/// <summary>The keys of one card of the page Security (<c>_KeyList</c>): security keys or passkeys.</summary>
public sealed record KeyListModel(IReadOnlyList<Passkey> Keys, string Caption, string? BrandId);
