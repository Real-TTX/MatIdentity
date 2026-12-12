using MatIdentity.Core.Activity;
using MatIdentity.Core.Clients;
using MatIdentity.Core.Configuration;
using MatIdentity.Core.Data;
using MatIdentity.Core.Entities;
using MatIdentity.Core.Users;
using MatIdentity.Web.Support;
using Microsoft.Extensions.Options;

namespace MatIdentity.Web.Infrastructure;

/// <summary>
/// At start: removes a migration lock left behind by a stopped process, applies the EF Core migrations, makes sure MatIdentity's own API has its scope
/// (<c>app:matidentity</c>), keeps the activity list small, and seeds the first administrator on an empty database (headless setups only) and the test account in Development.
/// </summary>
public static class DbBootstrapper
{
    /// <summary>How long the activity list keeps its lines.</summary>
    public const int ActivityDays = 90;

    public static async Task InitializeAsync(IServiceProvider services, ILogger logger)
    {
        using var scope = services.CreateScope();
        var provider = scope.ServiceProvider;

        var database = provider.GetRequiredService<DatabaseService>();
        if (await database.ReleaseStaleMigrationLockAsync())
        {
            logger.LogWarning("Removed a migration lock left behind by a process that was stopped while it migrated the database.");
        }

        await database.MigrateAsync();

        var clients = provider.GetRequiredService<ClientService>();
        await clients.EnsureAppScopeAsync(ClientRules.SelfId, Ui.App.Name);
        // The scopes of the apps that call every app follow the current rule (MatIdentity's own API is no longer part of "every app").
        await clients.SyncAllCallersAsync();
        await provider.GetRequiredService<ActivityService>().PruneAsync(ActivityDays);

        var users = provider.GetRequiredService<UserService>();
        // Registrations whose address was never confirmed.
        await users.PruneUnconfirmedAsync(MatIdentity.Web.Pages.Account.RegisterModel.ConfirmDays);

        var options = provider.GetRequiredService<IOptions<MatIdentityOptions>>().Value;
        var environment = provider.GetRequiredService<IHostEnvironment>();

        // Seed the initial administrator only on a fresh database AND only when explicitly enabled
        // (headless/automated deployments). Otherwise the first-run setup page creates the admin.
        if (options.Admin.Seed && await users.CountAsync() == 0)
        {
            var admin = options.Admin;
            // Every account has an e-mail address: MatIdentity__Admin__Email, or a user name that is one.
            var email = AccountRules.NormalizeEmail(admin.Email) ?? (admin.Username is { } name && AccountRules.LooksLikeEmail(name) ? name.Trim() : null);
            var username = admin.Username is { } given && AccountRules.LooksLikeEmail(given) ? null : admin.Username;
            if (email is null)
            {
                // A headless install of before the e-mail rules (MatIdentity__Admin__Username=admin alone) ends up here: say exactly what is missing, and that the
                // setup page is open until somebody uses it.
                logger.LogError(
                    "MatIdentity__Admin__Seed is true, but MatIdentity__Admin__Email is not set: the first administrator was not created (every account signs in with its "
                    + "e-mail address). Set MatIdentity__Admin__Email (for example admin@example.com) and restart, or open /Setup now: until an administrator exists, "
                    + "whoever opens /Setup first creates one.");
            }
            else if (await users.CheckAccountAsync(username, email) is { Count: > 0 } errors)
            {
                logger.LogError(
                    "The first administrator was not created ({Problems}): correct MatIdentity__Admin__Email / MatIdentity__Admin__Username and restart, or open /Setup now: "
                    + "until an administrator exists, whoever opens /Setup first creates one.", string.Join(" ", errors.Values));
            }
            else
            {
                await users.CreateAsync(username, admin.DisplayName, email, admin.Password, UserRole.Admin, mustChangePassword: true);
                logger.LogWarning("Seeded initial administrator '{Email}'. The initial password must be changed on first login.", email);
            }
        }

        // Local/dev only (never in Production): a ready-to-use test account so testing never touches the real admin.
        if (environment.IsDevelopment() && await users.GetByEmailAsync(DevAccount.Email) is null)
        {
            var dev = await users.CreateAsync(null, "Admin", DevAccount.Email, DevAccount.Password, UserRole.Admin, mustChangePassword: false);
            await users.SetEmailVerifiedAsync(dev.Id);
            logger.LogWarning("Seeded local test account '{Email}' (Development only).", DevAccount.Email);
        }
    }
}

/// <summary>The ready-to-use account of a Development start (never in Production): it signs in with its e-mail address.</summary>
public static class DevAccount
{
    public const string Email = "admin@example.com";
    public const string Password = "Start12345";
}
