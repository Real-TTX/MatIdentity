using System.ComponentModel.DataAnnotations;
using MatIdentity.Core.Activity;
using MatIdentity.Core.Auth;
using MatIdentity.Core.Entities;
using MatIdentity.Core.Users;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.RateLimiting;

namespace MatIdentity.Web.Pages.Account;

/// <summary>
/// The second step after the password: the code of the authenticator app, a recovery code, or a passkey. Only reachable within five minutes of a right
/// password (<see cref="SignInFlow"/>); five wrong codes and the person starts with the password again.
/// </summary>
[AllowAnonymous]
[EnableRateLimiting(RateLimits.SignIn)]
public class TwoFactorModel : PageModel
{
    private readonly TwoFactorService _twoFactor;
    private readonly UserService _users;
    private readonly ActivityService _activity;
    private readonly PasskeyService _passkeys;
    private readonly AuthService _auth;
    private readonly EmailCodeService _emailCodes;

    public TwoFactorModel(TwoFactorService twoFactor, UserService users, ActivityService activity, PasskeyService passkeys, AuthService auth, EmailCodeService emailCodes)
    {
        _emailCodes = emailCodes;
        _auth = auth;
        _twoFactor = twoFactor;
        _users = users;
        _activity = activity;
        _passkeys = passkeys;
    }

    [BindProperty(SupportsGet = true)]
    public string? ReturnUrl { get; set; }

    [BindProperty]
    [Required(ErrorMessage = "Please enter the code.")]
    [Display(Name = "Code")]
    public string Code { get; set; } = string.Empty;

    public string? ErrorMessage { get; private set; }

    public bool HasAuthenticator { get; private set; }

    /// <summary>The person has a security key or a passkey, and it works at this address (<see cref="PasskeyAddress"/>).</summary>
    public bool HasPasskey { get; private set; }

    /// <summary>The person has a security key or a passkey, but the page was opened at an IP address, where browsers refuse it.</summary>
    public bool PasskeyNeedsName { get; private set; }

    /// <summary>Recovery codes are left (they come with the first second step of any kind).</summary>
    public bool HasRecoveryCodes { get; private set; }

    /// <summary>The person may ask for a code by mail (the setting, a confirmed address, mail).</summary>
    public bool EmailCodeOffered { get; private set; }

    /// <summary>A code by mail is open: the field takes it.</summary>
    public bool EmailCodeOpen { get; private set; }

    /// <summary>Where the code went, partly hidden.</summary>
    public string MaskedEmail { get; private set; } = string.Empty;

    /// <summary>What became of the request for a code by mail.</summary>
    public string? InfoMessage { get; private set; }

    /// <summary>The field for a code: for the authenticator app, a recovery code or a code by mail.</summary>
    public bool AcceptsCode => HasAuthenticator || HasRecoveryCodes || EmailCodeOpen;

    /// <summary>Back to the password, for the same app.</summary>
    public string CancelUrl => "/Account/Login" + (string.IsNullOrEmpty(ReturnUrl) ? string.Empty : "?returnUrl=" + Uri.EscapeDataString(ReturnUrl));

    public async Task<IActionResult> OnGetAsync()
        => await LoadAsync() is null ? RedirectToPage("/Account/Login", new { returnUrl = ReturnUrl }) : Page();

    public async Task<IActionResult> OnPostAsync()
    {
        var pending = await SignInFlow.PendingAsync(HttpContext);
        var user = await LoadAsync();
        if (pending is null || user is null || user.LockedUntil > DateTime.UtcNow)
        {
            return RedirectToPage("/Account/Login", new { returnUrl = ReturnUrl });
        }

        if (!ModelState.IsValid)
        {
            return Page();
        }

        var (ok, recovery) = await _twoFactor.VerifyAsync(user.Id, Code, HttpContext.RequestAborted);
        var byMail = !ok && await _emailCodes.VerifyAsync(user, Code, HttpContext.RequestAborted);
        if (!ok && !byMail)
        {
            await _activity.WriteAsync(ActivityKind.SignInFailed, user, ipAddress: HttpContext.Connection.RemoteIpAddress?.ToString(), detail: "Wrong code", ct: HttpContext.RequestAborted);
            // Wrong codes count like wrong passwords: ten in a row lock the account (the five-try limit alone could be restarted with the password).
            if (await _auth.RegisterFailureAsync(user, HttpContext.RequestAborted))
            {
                await _activity.WriteAsync(ActivityKind.AccountLocked, user, ipAddress: HttpContext.Connection.RemoteIpAddress?.ToString(),
                    detail: $"{AuthService.MaxFailedAttempts} wrong attempts in a row: locked for {(int)AuthService.LockoutDuration.TotalMinutes} minutes", ct: HttpContext.RequestAborted);
                await HttpContext.SignOutAsync(SignInFlow.TwoFactorScheme);
                return RedirectToPage("/Account/Login", new { returnUrl = ReturnUrl });
            }

            if (await SignInFlow.FailedAttemptAsync(HttpContext, user.Id))
            {
                return RedirectToPage("/Account/Login", new { returnUrl = ReturnUrl });
            }

            ErrorMessage = EmailCodeOpen
                ? "This code is not right. Use the code of the mail, the code your app shows now, or one of your recovery codes."
                : "This code is not right. Use the code your app shows now, or one of your recovery codes.";
            return Page();
        }

        await SignInFlow.CompleteAsync(HttpContext, user, pending.Remember, byMail ? "with a code by e-mail" : recovery ? "with a recovery code" : "with the authenticator app",
            pending.Amr.Append(SignInFlow.Amr.Otp));
        return Redirect(SignInBranding.ContinueTo(HttpContext, !string.IsNullOrEmpty(ReturnUrl) && Url.IsLocalUrl(ReturnUrl) ? ReturnUrl : "/"));
    }

    /// <summary>"Send a code by e-mail": a code to the confirmed address (at most one a minute, five an hour), then the same page with the field for it.</summary>
    public async Task<IActionResult> OnPostSendCodeAsync()
    {
        var user = await LoadAsync();
        if (user is null || user.LockedUntil > DateTime.UtcNow)
        {
            return RedirectToPage("/Account/Login", new { returnUrl = ReturnUrl });
        }

        ModelState.Clear();
        var brand = (await SignInBranding.ResolveAsync(HttpContext))?.Info;
        var result = await _emailCodes.SendAsync(user, brand, HttpContext.RequestAborted);
        if (result == EmailCodeResult.Sent)
        {
            await _activity.WriteAsync(ActivityKind.SignInCodeSent, user, ipAddress: HttpContext.Connection.RemoteIpAddress?.ToString(), ct: HttpContext.RequestAborted);
        }

        EmailCodeOpen = await _emailCodes.IsOpenAsync(user.Id, HttpContext.RequestAborted);
        InfoMessage = result switch
        {
            EmailCodeResult.Sent => $"We sent a code to {MaskedEmail}. It works for {(int)AccountTokenService.SignInCodeLifetime.TotalMinutes} minutes.",
            EmailCodeResult.TooSoon => $"A code went to {MaskedEmail} a moment ago; it still works. Ask for a new one in a minute.",
            _ => null,
        };
        ErrorMessage = result switch
        {
            EmailCodeResult.TooMany => $"You asked for {EmailCodeService.MaxPerHour} codes in the last hour. Use the last one, or try again later.",
            EmailCodeResult.NotOffered => "A code by e-mail is not offered for this account.",
            _ => null,
        };
        return Page();
    }

    private async Task<User?> LoadAsync()
    {
        if (await SignInFlow.PendingAsync(HttpContext) is not { } pending || await _users.GetAsync(pending.UserId, HttpContext.RequestAborted) is not { IsActive: true } user)
        {
            return null;
        }

        HasAuthenticator = user.TotpEnabled;
        var anyPasskey = await _passkeys.AnyAsync(user.Id, HttpContext.RequestAborted);
        HasPasskey = anyPasskey && PasskeyAddress.HasName(Request);
        PasskeyNeedsName = anyPasskey && !HasPasskey;
        HasRecoveryCodes = TwoFactorService.RecoveryCodesLeft(user) > 0;
        EmailCodeOffered = await _emailCodes.IsOfferedAsync(user, HttpContext.RequestAborted);
        EmailCodeOpen = EmailCodeOffered && await _emailCodes.IsOpenAsync(user.Id, HttpContext.RequestAborted);
        MaskedEmail = EmailCodeService.Mask(user.Email);
        return user;
    }
}
