using System.Text.Json;
using MatIdentity.Core;
using MatIdentity.Core.Activity;
using MatIdentity.Core.Auth;
using MatIdentity.Core.Clients;
using MatIdentity.Core.Configuration;
using MatIdentity.Core.Data;
using MatIdentity.Core.Entities;
using MatIdentity.Core.Mail;
using MatIdentity.Core.Users;
using MatIdentity.Web.Support;
using MatPlatform;

namespace MatIdentity.Web.Platform;

/// <summary>
/// MatIdentity as an app of the platform contract (MatPlatform, <c>AddMatPlatform</c> in Program.cs): how Mattiverse shows it (tiles, settings, buttons), what it provides
/// (<c>identity.oidc</c>: an OpenID Connect client per app, <see cref="IdentityBindings"/>) and consumes (<c>mail.smtp</c>), what its values are and what the buttons do.
/// The settings are the same as on the Settings page, checked by the same <see cref="SystemConfigService"/> (<c>MatPlatformOptions.CheckValues</c> is off).
/// </summary>
public sealed class IdentityPlatform : IMatPlatformState, IMatPlatformConfiguration, IMatPlatformActions, IMatPlatformHealth
{
    private static readonly ActivityKind[] SignIns = [ActivityKind.SignIn];
    private static readonly ActivityKind[] Failures = [ActivityKind.SignInFailed];

    /// <summary>The settings of the own SMTP server; fixed when MatSMTP is set.</summary>
    private static readonly string[] MailKeys = ["smtpHost", "smtpPort", "smtpTls", "smtpFrom", "smtpUsername", "smtpPassword"];

    private readonly DatabaseService _database;
    private readonly UserService _users;
    private readonly ClientService _clients;
    private readonly SessionService _sessions;
    private readonly ActivityService _activity;
    private readonly SystemConfigService _config;
    private readonly TokenRevoker _revoker;
    private readonly MailService _mail;

    public IdentityPlatform(DatabaseService database, UserService users, ClientService clients, SessionService sessions, ActivityService activity, SystemConfigService config, TokenRevoker revoker, MailService mail)
    {
        _mail = mail;
        _revoker = revoker;
        _database = database;
        _users = users;
        _clients = clients;
        _sessions = sessions;
        _activity = activity;
        _config = config;
    }

    /// <summary>
    /// The definition of <c>GET /api</c>. MatIdentity speaks English; only the words of its capabilities follow the caller's language (<see cref="MatPlatformBuilder.T"/>).
    /// <paramref name="smtp"/>: the <c>MATSMTP_*</c> variables, which fix the mail settings.
    /// </summary>
    public static void Describe(MatPlatformBuilder o, MatSmtpSettings smtp)
    {
        ArgumentNullException.ThrowIfNull(o);
        ArgumentNullException.ThrowIfNull(smtp);

        o.App(Ui.App.Id, Ui.App.Name, Ui.App.Tagline, AppVersion.Current, "/img/logo.svg", Ui.App.Accent);
        o.Page("overview", "Overview", "dashboard",
            MatSection.Tiles("users", "apps", "sessions", "signInsToday", "failedToday", "lastSignIn"),
            MatSection.Actions("openAdmin", "openApps", "signOutEveryone"));
        o.Page("settings", "Settings", "settings",
            MatSection.Form("General", "instanceName", "issuer"),
            MatSection.Form("Sign-in", "sessionLifetimeDays", "accessTokenMinutes", "passwordMinLength", "allowRegistration", "allowUsernameSignIn", "allowEmailCode", "mfaRequired"),
            MatSection.Form("Mail", MailKeys));

        o.Tile(new MatStateItem("users", "People", "number") { Icon = "users" })
            .Tile(new MatStateItem("apps", "Apps", "number") { Icon = "apps" })
            .Tile(new MatStateItem("sessions", "Signed in now", "number") { Icon = "key" })
            .Tile(new MatStateItem("signInsToday", "Sign-ins in 24 h", "number") { Icon = "login" })
            .Tile(new MatStateItem("failedToday", "Failed sign-ins in 24 h", "number") { Icon = "alert", WarnAbove = 10, ErrorAbove = 50 })
            .Tile(new MatStateItem("lastSignIn", "Last sign-in", "time"));

        o.Field(new MatField("instanceName", "Name", "text") { Required = true, Max = 80, Hint = "Shown on the sign-in page and in the menu." })
            .Field(new MatField("issuer", "Public address", "url")
            {
                Placeholder = "https://id.example.com",
                Hint = "The address the apps reach MatIdentity at. Empty: the address of each request.",
                Restart = true,
            })
            .Field(new MatField("sessionLifetimeDays", "Stay signed in (days)", "number")
            {
                Required = true, Min = SystemConfigService.MinSessionDays, Max = SystemConfigService.MaxSessionDays,
                Hint = "Without activity a person has to sign in again after this many days.",
            })
            .Field(new MatField("accessTokenMinutes", "Access token (minutes)", "number")
            {
                Required = true, Min = SystemConfigService.MinTokenMinutes, Max = SystemConfigService.MaxTokenMinutes,
                Hint = "Short is safer; the apps renew it on their own.", Restart = true,
            })
            .Field(new MatField("passwordMinLength", "Shortest password", "number")
            {
                Required = true, Min = PasswordPolicy.Floor, Max = PasswordPolicy.Ceiling,
                Hint = "For new passwords.",
            })
            .Field(new MatField("allowRegistration", "People may create their own account", "bool") { Hint = "Needs mail and the public address; the account works after the address is confirmed." })
            .Field(new MatField("allowUsernameSignIn", "Allow signing in with the username", "bool") { Hint = "The e-mail address always signs in." })
            .Field(new MatField("allowEmailCode", "Offer a code by e-mail when the second step is not at hand", "bool") { Hint = "For people with a second step and a confirmed address; then the mailbox alone opens an account." })
            .Field(new MatField("mfaRequired", "Second step required", "select")
            {
                Options = [new("off", "Off"), new("admins", "For administrators"), new("everyone", "For everyone")],
                Hint = "Who has to use an authenticator app, a security key or a passkey after the password.",
            });
        foreach (var field in MailFields())
        {
            // With MatSMTP the mail goes there: shown, not changeable (PUT /api/configure refuses it).
            o.Field(smtp.Fix(field, "en"));
        }

        o.LinkAction("openAdmin", "Open MatIdentity", "external", "/")
            .LinkAction("openApps", "Manage apps", "apps", "/Apps")
            .PostAction("signOutEveryone", "Sign everyone out", "logout", "Sign everyone out? Every person has to sign in again, in every app.", danger: true);

        // A binding of identity.oidc is an OpenID Connect client of the consumer (IdentityBindings); the mail goes through MatSMTP when it is bound.
        o.Provides(MatCapabilities.IdentityOidc, label: o.T("Meldet Personen an für", "Signs people in for"))
            .Provides(MatPeople.Capability, label: o.T("Nennt seine Personen", "Names its people to"))
            .Consumes(MatCapabilities.MailSmtp, optional: true);
    }

    private static MatField[] MailFields() =>
    [
        new MatField("smtpHost", "SMTP server", "text") { Placeholder = "smtp.example.com", Hint = "For password resets, invitations and confirming e-mail addresses. Empty: no mail." },
        new MatField("smtpPort", "Port", "number") { Min = 1, Max = 65535 },
        new MatField("smtpTls", "Security", "select") { Options = [new("starttls", "STARTTLS (587)"), new("tls", "TLS (465)"), new("none", "None")] },
        new MatField("smtpFrom", "Sender", "email") { Placeholder = "id@example.com" },
        new MatField("smtpUsername", "User", "text"),
        new MatField("smtpPassword", "Password", "secret") { Hint = "Never sent back; empty keeps it." },
    ];

    public async Task<IReadOnlyList<MatHealthCheck>> CheckHealthAsync(MatPlatformCall call, CancellationToken ct)
    {
        var checks = new List<MatHealthCheck>
        {
            await _database.CanReadAsync(ct) ? new MatHealthCheck("database", "ok") : new MatHealthCheck("database", "down", "The database cannot be read."),
        };

        if (await _users.CountActiveAdminsAsync(ct) == 0 && await _users.CountAsync(ct) > 0)
        {
            checks.Add(new MatHealthCheck("administrators", "degraded", "No active administrator."));
        }

        return checks;
    }

    public Task<IReadOnlyDictionary<string, MatStateValue>> GetStateAsync(MatPlatformCall call, CancellationToken ct) => StateAsync(ct);

    /// <summary>The values of the tiles (also the figures of the start page).</summary>
    public async Task<IReadOnlyDictionary<string, MatStateValue>> StateAsync(CancellationToken ct)
    {
        var day = DateTime.UtcNow.AddDays(-1);
        var failed = await _activity.CountSinceAsync(day, Failures, ct);
        var last = await _activity.LastAsync(ActivityKind.SignIn, ct);
        return new Dictionary<string, MatStateValue>
        {
            ["users"] = new(await _users.CountAsync(ct)),
            ["apps"] = new(await _clients.CountAsync(ct)),
            ["sessions"] = new(await _sessions.CountActiveAsync(ct)),
            ["signInsToday"] = new(await _activity.CountSinceAsync(day, SignIns, ct)),
            ["failedToday"] = new(failed, failed > 50 ? "error" : failed > 10 ? "warn" : null),
            ["lastSignIn"] = new(last is null ? null : new DateTimeOffset(DateTime.SpecifyKind(last.Value, DateTimeKind.Utc))),
        };
    }

    public async Task<IReadOnlyDictionary<string, object?>> GetConfigurationAsync(MatPlatformCall call, CancellationToken ct)
    {
        var config = await _config.GetAsync(ct);
        return new Dictionary<string, object?>
        {
            ["instanceName"] = config.InstanceName,
            ["issuer"] = config.Issuer,
            ["sessionLifetimeDays"] = config.SessionLifetimeDays,
            ["accessTokenMinutes"] = config.AccessTokenMinutes,
            ["passwordMinLength"] = config.PasswordMinLength,
            ["allowRegistration"] = config.AllowRegistration,
            ["allowUsernameSignIn"] = config.AllowUsernameSignIn,
            ["allowEmailCode"] = config.AllowEmailCode,
            ["mfaRequired"] = config.MfaRequired.ToString().ToLowerInvariant(),
            ["smtpHost"] = _mail.Relay.Target?.Host ?? config.SmtpHost,
            ["smtpPort"] = _mail.Relay.Target?.Port ?? config.SmtpPort,
            ["smtpTls"] = _mail.Relay.Target is { } relay ? SmtpTarget.Name(relay.Tls) : config.SmtpTls,
            ["smtpFrom"] = _mail.Relay.Target?.From ?? config.SmtpFrom,
            ["smtpUsername"] = _mail.Relay.Target is { } fixedTarget ? fixedTarget.Username : config.SmtpUsername,
            // A secret is never sent back: only whether it is set.
            ["smtpPassword"] = MatSecret.Of(_mail.Relay.Target is { } withPassword ? withPassword.Password : config.SmtpPasswordProtected),
        };
    }

    public async Task<IReadOnlyDictionary<string, string>> ConfigureAsync(IReadOnlyDictionary<string, JsonElement> values, MatPlatformCall call, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(values);
        ArgumentNullException.ThrowIfNull(call);
        var caller = call.Caller;
        var config = await _config.GetAsync(ct);
        var errors = new Dictionary<string, string>();
        foreach (var (key, value) in values)
        {
            if (_mail.Relay.IsConfigured && MailKeys.Contains(key))
            {
                errors[key] = "Mattiverse sets the mail (MatSMTP); it cannot be changed here.";
                continue;
            }

            switch (key)
            {
                case "smtpHost" or "smtpFrom" or "smtpUsername" or "smtpTls" when value.ValueKind is JsonValueKind.String or JsonValueKind.Null:
                    var text = value.ValueKind == JsonValueKind.Null ? null : value.GetString();
                    _ = key switch
                    {
                        "smtpHost" => config.SmtpHost = text,
                        "smtpFrom" => config.SmtpFrom = text,
                        "smtpUsername" => config.SmtpUsername = text,
                        _ => config.SmtpTls = text ?? "starttls",
                    };
                    break;
                case "smtpPort" when value.TryGetInt32Strict(out var port):
                    config.SmtpPort = port;
                    break;
                case "smtpPassword" when value.ValueKind is JsonValueKind.String or JsonValueKind.Null:
                    if (!string.IsNullOrEmpty(value.GetString()))
                    {
                        config.SmtpPasswordProtected = _mail.ProtectPassword(value.GetString());
                    }

                    break;
                case "smtpHost" or "smtpFrom" or "smtpUsername" or "smtpTls" or "smtpPassword":
                    errors[key] = "Enter a text.";
                    break;
                case "smtpPort":
                    errors[key] = "Enter a whole number.";
                    break;
                case "instanceName" when value.ValueKind == JsonValueKind.String:
                    config.InstanceName = value.GetString()!;
                    break;
                case "issuer" when value.ValueKind is JsonValueKind.String or JsonValueKind.Null:
                    config.Issuer = value.ValueKind == JsonValueKind.Null ? null : value.GetString();
                    break;
                case "sessionLifetimeDays" when value.TryGetInt32Strict(out var days):
                    config.SessionLifetimeDays = days;
                    break;
                case "accessTokenMinutes" when value.TryGetInt32Strict(out var minutes):
                    config.AccessTokenMinutes = minutes;
                    break;
                case "passwordMinLength" when value.TryGetInt32Strict(out var length):
                    config.PasswordMinLength = length;
                    break;
                case "allowRegistration" when value.ValueKind is JsonValueKind.True or JsonValueKind.False:
                    config.AllowRegistration = value.GetBoolean();
                    break;
                case "allowUsernameSignIn" when value.ValueKind is JsonValueKind.True or JsonValueKind.False:
                    config.AllowUsernameSignIn = value.GetBoolean();
                    break;
                case "allowEmailCode" when value.ValueKind is JsonValueKind.True or JsonValueKind.False:
                    config.AllowEmailCode = value.GetBoolean();
                    break;
                case "mfaRequired" when value.ValueKind is JsonValueKind.String && Enum.TryParse<MfaScope>(value.GetString(), ignoreCase: true, out var scope) && Enum.IsDefined(scope):
                    config.MfaRequired = scope;
                    break;
                case "mfaRequired":
                    errors[key] = "Choose off, admins or everyone.";
                    break;
                case "allowRegistration" or "allowUsernameSignIn" or "allowEmailCode":
                    errors[key] = "Enter true or false.";
                    break;
                case "instanceName" or "issuer":
                    errors[key] = "Enter a text.";
                    break;
                case "sessionLifetimeDays" or "accessTokenMinutes" or "passwordMinLength":
                    errors[key] = "Enter a whole number.";
                    break;
                default:
                    errors[key] = "There is no such setting.";
                    break;
            }
        }

        if (errors.Count > 0)
        {
            return errors;
        }

        var before = await _config.GetAsync(ct);
        var saveErrors = await _config.SaveAsync(config, ct);
        if (saveErrors.Count == 0 && SystemConfigService.Changes(before, config) is { Count: > 0 } changed)
        {
            await _activity.WriteAsync(ActivityKind.SettingsChanged, username: caller, detail: "Through the API: " + string.Join(", ", changed), ct: ct);
        }

        return saveErrors;
    }

    public async Task<MatActionResult?> RunActionAsync(string id, MatPlatformCall call, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(call);
        switch (id)
        {
            case "signOutEveryone":
                var (sessions, tokens) = await SignOutEveryoneAsync(_sessions, _revoker, ct);
                await _activity.WriteAsync(ActivityKind.EveryoneSignedOut, username: call.Caller, detail: $"({sessions} sessions, {tokens} app sign-ins)", ct: ct);
                return new MatActionResult(true, $"{sessions} sessions and {tokens} app sign-ins ended.");
            default:
                return null;
        }
    }

    /// <summary>Ends every session here and every refresh token of the apps: everyone has to sign in again, everywhere. Also used by the Settings page.</summary>
    public static async Task<(int Sessions, int Tokens)> SignOutEveryoneAsync(SessionService sessions, TokenRevoker revoker, CancellationToken ct)
        => (await sessions.InvalidateEveryoneAsync(ct), await revoker.RevokeAllAsync(ct));
}

internal static class JsonElementExtensions
{
    /// <summary>A whole number sent as a JSON number (not a string, not a fraction).</summary>
    public static bool TryGetInt32Strict(this JsonElement value, out int number)
    {
        number = 0;
        return value.ValueKind == JsonValueKind.Number && value.TryGetInt32(out number);
    }
}
