using MatIdentity.Core.Data;
using MatIdentity.Core.Entities;
using Microsoft.EntityFrameworkCore;

namespace MatIdentity.Core.Activity;

/// <summary>Writes and reads the activity list (<see cref="ActivityEntry"/>): sign-ins, tokens, changes to clients.</summary>
public sealed class ActivityService
{
    private readonly MatIdentityDbContext _db;

    public ActivityService(MatIdentityDbContext db)
    {
        _db = db;
    }

    public async Task WriteAsync(ActivityKind kind, User? user = null, string? username = null, string? clientId = null, string? ipAddress = null, string? detail = null, CancellationToken ct = default)
    {
        _db.Activity.Add(new ActivityEntry
        {
            Kind = kind,
            UserId = user?.Id,
            Username = Truncate(user?.Login ?? username, 128),
            ClientId = Truncate(clientId, 100),
            IpAddress = Truncate(ipAddress, 64),
            Detail = Truncate(detail, 500),
        });
        await _db.SaveChangesAsync(ct);
    }

    public Task<List<ActivityEntry>> GetAllAsync(CancellationToken ct = default)
        => _db.Activity.AsNoTracking().OrderByDescending(a => a.Id).ToListAsync(ct);

    public Task<List<ActivityEntry>> GetRecentAsync(int count, CancellationToken ct = default)
        => _db.Activity.AsNoTracking().OrderByDescending(a => a.Id).Take(count).ToListAsync(ct);

    /// <summary>How many entries of these kinds there were since <paramref name="sinceUtc"/>.</summary>
    public Task<int> CountSinceAsync(DateTime sinceUtc, IReadOnlyCollection<ActivityKind> kinds, CancellationToken ct = default)
        => _db.Activity.CountAsync(a => a.CreateDate >= sinceUtc && kinds.Contains(a.Kind), ct);

    /// <summary>The time of the last entry of a kind, or null.</summary>
    public async Task<DateTime?> LastAsync(ActivityKind kind, CancellationToken ct = default)
        => await _db.Activity.Where(a => a.Kind == kind).OrderByDescending(a => a.Id).Select(a => (DateTime?)a.CreateDate).FirstOrDefaultAsync(ct);

    /// <summary>When each of these apps last got a token (a person signed in to it, or a machine token), as far as the list knows (90 days); an app without one is missing.</summary>
    public Task<Dictionary<string, DateTime>> LastTokenAsync(IReadOnlyCollection<string> clientIds, CancellationToken ct = default)
        => _db.Activity.AsNoTracking()
            .Where(a => (a.Kind == ActivityKind.AppSignIn || a.Kind == ActivityKind.MachineToken) && a.ClientId != null && clientIds.Contains(a.ClientId))
            .GroupBy(a => a.ClientId!)
            .Select(g => new { ClientId = g.Key, Last = g.Max(a => a.CreateDate) })
            .ToDictionaryAsync(g => g.ClientId, g => g.Last, ct);

    /// <summary>Removes entries older than <paramref name="days"/> days (kept small, it is no archive). Returns how many.</summary>
    public Task<int> PruneAsync(int days, CancellationToken ct = default)
    {
        var limit = DateTime.UtcNow.AddDays(-days);
        return _db.Activity.IgnoreQueryFilters().Where(a => a.CreateDate < limit).ExecuteDeleteAsync(ct);
    }

    /// <summary>The words for a kind, as the activity list shows them.</summary>
    public static string Describe(ActivityKind kind) => kind switch
    {
        ActivityKind.SignIn => "Signed in",
        ActivityKind.SignInFailed => "Sign-in failed",
        ActivityKind.SignOut => "Signed out",
        ActivityKind.AppSignIn => "Signed in to an app",
        ActivityKind.MachineToken => "Machine token",
        ActivityKind.ClientCreated => "App added",
        ActivityKind.ClientChanged => "App changed",
        ActivityKind.ClientDeleted => "App removed",
        ActivityKind.ClientSecretRenewed => "App secret renewed",
        ActivityKind.AccessDenied => "No access to the app",
        ActivityKind.PasswordResetSent => "Password link sent",
        ActivityKind.SignInCodeSent => "Sign-in code sent by mail",
        ActivityKind.PasswordSetByLink => "Password set by link",
        ActivityKind.InvitationSent => "Invitation sent",
        ActivityKind.EmailVerified => "E-mail confirmed",
        ActivityKind.PersonCreated => "Person added",
        ActivityKind.PersonChanged => "Person changed",
        ActivityKind.PersonDeleted => "Person deleted",
        ActivityKind.SecondStepReset => "Second step reset",
        ActivityKind.GroupSaved => "Group saved",
        ActivityKind.GroupDeleted => "Group deleted",
        ActivityKind.SettingsChanged => "Settings changed",
        ActivityKind.EveryoneSignedOut => "Everyone signed out",
        ActivityKind.AccountLocked => "Account locked",
        ActivityKind.ConfigurationExported => "Configuration exported",
        _ => kind.ToString(),
    };

    private static string? Truncate(string? value, int max) => value is { Length: > 0 } && value.Length > max ? value[..max] : value;
}
