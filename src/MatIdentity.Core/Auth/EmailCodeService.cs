using System.Security.Cryptography;
using System.Text;
using MatIdentity.Core.Clients;
using MatIdentity.Core.Configuration;
using MatIdentity.Core.Data;
using MatIdentity.Core.Entities;
using MatIdentity.Core.Mail;
using MatIdentity.Core.Users;
using Microsoft.EntityFrameworkCore;

namespace MatIdentity.Core.Auth;

/// <summary>What became of a request for a code by mail.</summary>
public enum EmailCodeResult
{
    Sent,

    /// <summary>A code went out less than <see cref="EmailCodeService.Interval"/> ago; the one in the mail still works.</summary>
    TooSoon,

    /// <summary><see cref="EmailCodeService.MaxPerHour"/> codes in the last hour.</summary>
    TooMany,

    /// <summary>The setting is off, the person has no second step or no confirmed address, or there is no mail.</summary>
    NotOffered,
}

/// <summary>
/// The way out of the second step when the phone or the key is not at hand: a code of six digits to the person's confirmed e-mail address (docs/ARCHITECTURE.md
/// "A code by mail"). Only for somebody who has a second step and has just given the right password (the page of the second step), only when an administrator
/// allows it (<see cref="SystemConfig.AllowEmailCode"/>), at most one mail a minute and <see cref="MaxPerHour"/> an hour; a code works once, for ten minutes,
/// and a new one ends the old. Wrong codes count like the other wrong codes of the second step (five end the attempt, ten in a row lock the account).
/// Only a salted hash of the code is kept (<see cref="AccountToken"/> of the purpose <see cref="AccountTokenPurpose.SignInCode"/>).
/// </summary>
public sealed class EmailCodeService
{
    public const int MaxPerHour = 5;

    public static readonly TimeSpan Interval = TimeSpan.FromMinutes(1);

    private readonly MatIdentityDbContext _db;
    private readonly TwoFactorService _twoFactor;
    private readonly AccountTokenService _tokens;
    private readonly MailService _mail;
    private readonly MailQueue _queue;
    private readonly SystemConfigService _config;
    private readonly TimeProvider _time;

    public EmailCodeService(MatIdentityDbContext db, TwoFactorService twoFactor, AccountTokenService tokens, MailService mail, MailQueue queue, SystemConfigService config, TimeProvider time)
    {
        _db = db;
        _twoFactor = twoFactor;
        _tokens = tokens;
        _mail = mail;
        _queue = queue;
        _config = config;
        _time = time;
    }

    /// <summary>Whether this person may ask for a code by mail now: the setting is on, they have a second step and a confirmed address, and mail works.</summary>
    public async Task<bool> IsOfferedAsync(User user, CancellationToken ct = default)
        => (await _config.GetAsync(ct)).AllowEmailCode && user is { IsActive: true, EmailVerified: true } && !string.IsNullOrEmpty(user.Email)
           && await _twoFactor.NeedsSecondStepAsync(user, ct) && await _mail.IsAvailableAsync(ct);

    /// <summary>Sends a new code (the open one stops working), within the limits.</summary>
    public async Task<EmailCodeResult> SendAsync(User user, BrandInfo? brand = null, CancellationToken ct = default)
    {
        if (!await IsOfferedAsync(user, ct))
        {
            return EmailCodeResult.NotOffered;
        }

        var now = Now();
        var recent = await _db.AccountTokens.IgnoreQueryFilters()
            .Where(t => t.UserId == user.Id && t.Purpose == AccountTokenPurpose.SignInCode && t.CreateDate >= now.AddHours(-1))
            .Select(t => t.CreateDate).ToListAsync(ct);
        if (recent.Count >= MaxPerHour)
        {
            return EmailCodeResult.TooMany;
        }

        if (recent.Count > 0 && recent.Max() > now - Interval)
        {
            return EmailCodeResult.TooSoon;
        }

        await _tokens.RevokeAsync(user.Id, AccountTokenPurpose.SignInCode, ct);
        var code = RandomNumberGenerator.GetInt32(0, 1_000_000).ToString("D6");
        var salt = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
        _db.AccountTokens.Add(new AccountToken
        {
            UserId = user.Id,
            Purpose = AccountTokenPurpose.SignInCode,
            TokenHash = salt + ":" + Hash(salt, user.Id, code),
            Email = user.Email,
            ExpiresAt = now.Add(AccountTokenService.SignInCodeLifetime),
        });
        await _db.SaveChangesAsync(ct);

        var instance = brand is { HideIdentity: true } ? brand.Name : (await _config.GetAsync(ct)).InstanceName;
        _queue.Enqueue(MailTemplates.SignInCode(user.Email!, user.DisplayName, instance, code, AccountTokenService.SignInCodeLifetime));
        return EmailCodeResult.Sent;
    }

    /// <summary>Whether a code by mail is open for this person (sent, unused, not expired): the page then takes it in the field of the code.</summary>
    public async Task<bool> IsOpenAsync(long userId, CancellationToken ct = default)
    {
        var now = Now();
        return await _db.AccountTokens.AnyAsync(t => t.UserId == userId && t.Purpose == AccountTokenPurpose.SignInCode && t.UsedAt == null && t.ExpiresAt > now, ct);
    }

    /// <summary>
    /// True when <paramref name="code"/> is the open code of this person, sent to the address they still have and while the setting is on; the code is used up.
    /// </summary>
    public async Task<bool> VerifyAsync(User user, string? code, CancellationToken ct = default)
    {
        var input = new string((code ?? string.Empty).Where(char.IsAsciiDigit).ToArray());
        if (input.Length != 6 || !await IsOfferedAsync(user, ct))
        {
            return false;
        }

        var now = Now();
        var open = await _db.AccountTokens
            .Where(t => t.UserId == user.Id && t.Purpose == AccountTokenPurpose.SignInCode && t.UsedAt == null && t.ExpiresAt > now)
            .ToListAsync(ct);
        foreach (var token in open)
        {
            var parts = token.TokenHash.Split(':', 2);
            if (parts.Length == 2
                && CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(parts[1]), Encoding.ASCII.GetBytes(Hash(parts[0], user.Id, input)))
                && string.Equals(token.Email?.Trim(), user.Email?.Trim(), StringComparison.OrdinalIgnoreCase))
            {
                await _tokens.UseAsync(token, ct);
                return true;
            }
        }

        return false;
    }

    /// <summary>"a•••@example.com": enough for the person to know where to look, not the whole address for whoever stands behind them.</summary>
    public static string Mask(string? email)
    {
        if (string.IsNullOrEmpty(email) || email.IndexOf('@') is var at && at < 1)
        {
            return email ?? string.Empty;
        }

        return email[0] + "•••" + email[at..];
    }

    private static string Hash(string salt, long userId, string code)
        => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes($"{salt}:{userId}:{code}")));

    private DateTime Now() => _time.GetUtcNow().UtcDateTime;
}
