using MatIdentity.Core.Access;
using MatIdentity.Core.Activity;
using MatIdentity.Core.Auth;
using MatIdentity.Core.Clients;
using MatIdentity.Core.Entities;
using MatIdentity.Core.Users;
using MatIdentity.Web.Platform;
using MatPlatform;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace MatIdentity.Web.Pages;

/// <summary>
/// The start page: the apps a person can open with this one sign-in (those with an address that were given to them), the state of the person's own second step,
/// and for an administrator the figures of <c>/api/state</c>, how many people have a second step and the last things that happened.
/// </summary>
public class IndexModel : PageModel
{
    private readonly ClientService _clients;
    private readonly ActivityService _activity;
    private readonly IdentityPlatform _platform;
    private readonly MatPlatformOptions _definition;
    private readonly PermissionService _permissions;
    private readonly UserService _users;
    private readonly PasskeyService _passkeys;
    private readonly MfaPolicyService _mfa;

    public IndexModel(ClientService clients, ActivityService activity, IdentityPlatform platform, MatPlatformOptions definition, PermissionService permissions, UserService users,
        PasskeyService passkeys, MfaPolicyService mfa)
    {
        _permissions = permissions;
        _users = users;
        _clients = clients;
        _activity = activity;
        _platform = platform;
        _definition = definition;
        _passkeys = passkeys;
        _mfa = mfa;
    }

    public IReadOnlyList<ClientInfo> Apps { get; private set; } = [];

    /// <summary>The tiles of the overview, as Mattiverse shows them: the definition and the values of the platform contract.</summary>
    public IReadOnlyList<(MatStateItem Item, MatStateValue Value)> Tiles { get; private set; } = [];

    public IReadOnlyList<ActivityEntry> Recent { get; private set; } = [];

    public bool HasAnyApp { get; private set; }

    /// <summary>The person's authenticator app is on.</summary>
    public bool TotpEnabled { get; private set; }

    /// <summary>The person's security keys.</summary>
    public int SecurityKeyCount { get; private set; }

    /// <summary>The person's passkeys.</summary>
    public int PasskeyCount { get; private set; }

    /// <summary>A second step is required of the person (the setting, an administrator, a group).</summary>
    public bool MfaRequired { get; private set; }

    public bool HasSecondStep => TotpEnabled || SecurityKeyCount + PasskeyCount > 0;

    /// <summary>For an administrator: the active people.</summary>
    public int ActivePeople { get; private set; }

    /// <summary>For an administrator: the active people with a second step (an authenticator app, a security key or a passkey).</summary>
    public int PeopleWithSecondStep { get; private set; }

    /// <summary>The share of <see cref="PeopleWithSecondStep"/> in percent, for the meter.</summary>
    public int SecondStepPercent => ActivePeople == 0 ? 0 : (int)Math.Round(100.0 * PeopleWithSecondStep / ActivePeople);

    public async Task OnGetAsync()
    {
        var ct = HttpContext.RequestAborted;
        var all = await _clients.GetAllAsync(ct);
        HasAnyApp = all.Count > 0;
        // Only the apps this person may open (the rules of each app).
        var user = User.GetUserId() is { } id ? await _users.GetAsync(id, ct) : null;
        var candidates = all.Where(c => c.AllowSignIn && !string.IsNullOrEmpty(c.HomeUrl)).ToList();
        var allowed = user is null ? new HashSet<string>() : await _permissions.AllowedAppsAsync(user, candidates.Select(c => c.ClientId), ct);
        Apps = candidates.Where(c => allowed.Contains(c.ClientId)).ToList();

        if (user is not null)
        {
            var keys = await _passkeys.ListAsync(user.Id, ct);
            TotpEnabled = user.TotpEnabled;
            SecurityKeyCount = keys.Count(k => k.IsSecurityKey);
            PasskeyCount = keys.Count - SecurityKeyCount;
            MfaRequired = await _mfa.IsRequiredAsync(user, ct);
        }

        if (User.IsAdmin())
        {
            var definition = _definition.Definition(_definition.DefaultLanguage, new MatAuthInfo(false, null));
            var values = await _platform.StateAsync(ct);
            Tiles = definition.State.Where(s => s.Widget == "number" && values.ContainsKey(s.Key)).Select(s => (s, values[s.Key])).ToList();
            Recent = await _activity.GetRecentAsync(6, ct);
            var people = (await _users.GetAllAsync(ct)).Where(u => u.IsActive).ToList();
            var keyCounts = await _passkeys.CountsAsync(ct);
            ActivePeople = people.Count;
            PeopleWithSecondStep = people.Count(u => u.TotpEnabled || keyCounts.GetValueOrDefault(u.Id) > 0);
        }
    }

    /// <summary>Where a tile of the overview leads (a figure is a link to the list behind it).</summary>
    public static string? TileHref(string key) => key switch
    {
        "users" => "/Users",
        "apps" => "/Apps",
        "sessions" or "signInsToday" or "failedToday" => "/Activity",
        _ => null,
    };

    /// <summary>The host of an app's address, the second line of its tile.</summary>
    public static string Host(string? url) => Uri.TryCreate(url, UriKind.Absolute, out var uri) ? uri.Host : url ?? string.Empty;
}
