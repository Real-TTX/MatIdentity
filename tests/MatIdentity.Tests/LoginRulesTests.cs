using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using MatIdentity.Core.Auth;
using MatIdentity.Core.Configuration;
using MatIdentity.Core.Data;
using MatIdentity.Core.Entities;
using MatIdentity.Core.Users;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace MatIdentity.Tests;

/// <summary>
/// The e-mail address and the user name (docs/ARCHITECTURE.md "E-mail and user name"): the address is required and unique without regard to case, the user name optional,
/// unique without regard to case and never with an "@", so nobody can take another person's address as their user name and with it their sign-in.
/// </summary>
[Collection(TestCollection.Name)]
public sealed class LoginRulesTests
{
    private readonly IdentityFactory _site;

    public LoginRulesTests(IdentityFactory site)
    {
        _site = site;
    }

    [Fact]
    public async Task Nobody_takes_the_e_mail_address_of_another_person_as_a_user_name()
    {
        var victim = await OidcKit.PersonAsync(_site, "victim-vera", "vera@example.test");

        using (var scope = _site.Services.CreateScope())
        {
            var users = scope.ServiceProvider.GetRequiredService<UserService>();
            // The service, the last guard: a user name with "@" is refused, whoever asks.
            var refused = await Assert.ThrowsAsync<AccountRuleException>(() => users.CreateAsync("vera@example.test", "Mallory", "mallory@example.test", OidcKit.Password, UserRole.User));
            Assert.Contains("username", refused.Errors.Keys);
            Assert.False(await users.SetUsernameAsync(victim.Id, "VERA@example.test"));
        }

        // The page of an administrator.
        var admin = await _site.AdminAsync();
        var page = await IdentityFactory.PostFormAsync(admin, "/Users/Edit", new()
        {
            ["Input.Username"] = "vera@example.test",
            ["Input.Email"] = "mallory2@example.test",
            ["Input.DisplayName"] = "Mallory",
            ["Input.Role"] = "User",
            ["Input.IsActive"] = "true",
            ["Input.Invite"] = "false",
            ["Input.Password"] = "Mallory-Pass-1",
            ["Input.ConfirmPassword"] = "Mallory-Pass-1",
        });
        Assert.Equal(HttpStatusCode.OK, page.StatusCode);
        Assert.Contains("cannot contain @", await page.Content.ReadAsStringAsync());

        // SCIM: a userName with "@" is the person's address; one that is not the address sent with it is refused, one that is somebody else's is taken.
        var scim = _site.CreateClient();
        scim.DefaultRequestHeaders.Add("X-Api-Key", IdentityFactory.ApiKey);
        var other = await scim.PostAsJsonAsync("/scim/v2/Users", new { userName = "vera@example.test", emails = new[] { new { value = "mallory3@example.test", primary = true } } });
        Assert.Equal(HttpStatusCode.BadRequest, other.StatusCode);
        var taken = await scim.PostAsJsonAsync("/scim/v2/Users", new { userName = "VERA@example.test" });
        Assert.Equal(HttpStatusCode.Conflict, taken.StatusCode);

        // The real person still signs in with their address, and the link of a forgotten password goes to them.
        using (var scope = _site.Services.CreateScope())
        {
            Assert.Equal(victim.Id, (await scope.ServiceProvider.GetRequiredService<AuthService>().FindAsync("Vera@Example.test"))!.Id);
        }

        Assert.Equal("/", await IdentityFactory.SignInAsync(_site.Browser(), "/Account/Login", "vera@example.test", OidcKit.Password));
    }

    [Fact]
    public async Task Bob_and_bob_are_one_name_and_an_address_in_any_case_is_one_address()
    {
        using var scope = _site.Services.CreateScope();
        var users = scope.ServiceProvider.GetRequiredService<UserService>();
        var bob = await users.CreateAsync("Bob", "Bob", "Bob.Builder@Example.test", OidcKit.Password, UserRole.User);

        Assert.Contains("username", (await users.CheckAccountAsync("bob", "other-bob@example.test")).Keys);
        Assert.Contains("email", (await users.CheckAccountAsync("bobby", "bob.builder@EXAMPLE.TEST")).Keys);
        await Assert.ThrowsAsync<AccountRuleException>(() => users.CreateAsync("BOB", "Bob 2", "bob2@example.test", OidcKit.Password, UserRole.User));

        // The user name and the address sign in, in any case.
        var auth = scope.ServiceProvider.GetRequiredService<AuthService>();
        Assert.Equal(bob.Id, (await auth.FindAsync("bob"))!.Id);
        Assert.Equal(bob.Id, (await auth.FindAsync("BOB"))!.Id);
        Assert.Equal(bob.Id, (await auth.FindAsync(" bob.builder@example.TEST "))!.Id);
        Assert.Equal("/", await IdentityFactory.SignInAsync(_site.Browser(), "/Account/Login", "bOB", OidcKit.Password));

        // The database itself refuses both, also past the service (an index on lower(...)).
        var db = scope.ServiceProvider.GetRequiredService<MatIdentityDbContext>();
        db.Users.Add(new User { Subject = Guid.NewGuid().ToString(), Username = "bOb", DisplayName = "x", Email = "bob-db@example.test", PasswordHash = "x" });
        await Assert.ThrowsAsync<DbUpdateException>(() => db.SaveChangesAsync());
        db.ChangeTracker.Clear();
        db.Users.Add(new User { Subject = Guid.NewGuid().ToString(), Username = null, DisplayName = "x", Email = "BOB.builder@example.test", PasswordHash = "x" });
        await Assert.ThrowsAsync<DbUpdateException>(() => db.SaveChangesAsync());
    }

    [Fact]
    public async Task Every_new_account_has_an_e_mail_address_and_the_user_name_is_optional()
    {
        using var scope = _site.Services.CreateScope();
        var users = scope.ServiceProvider.GetRequiredService<UserService>();
        await Assert.ThrowsAsync<AccountRuleException>(() => users.CreateAsync("no-mail", "No Mail", null, OidcKit.Password, UserRole.User));
        await Assert.ThrowsAsync<AccountRuleException>(() => users.CreateAsync("bad-mail", "Bad Mail", "not-an-address", OidcKit.Password, UserRole.User));

        var nameless = await users.CreateAsync(null, "Nameless", "nameless@example.test", OidcKit.Password, UserRole.User);
        Assert.Null(nameless.Username);
        Assert.Equal("nameless@example.test", nameless.Login);

        // An administrator cannot save a person without an address.
        var admin = await _site.AdminAsync();
        var page = await IdentityFactory.PostFormAsync(admin, "/Users/Edit", new()
        {
            ["Input.Username"] = "no-address",
            ["Input.DisplayName"] = "No Address",
            ["Input.Role"] = "User",
            ["Input.IsActive"] = "true",
            ["Input.Invite"] = "false",
            ["Input.Password"] = "Address-Pass-1",
            ["Input.ConfirmPassword"] = "Address-Pass-1",
        });
        Assert.Equal(HttpStatusCode.OK, page.StatusCode);
        Assert.Contains("Please enter an e-mail address.", await page.Content.ReadAsStringAsync());

        // SCIM without any address: 400.
        var scim = _site.CreateClient();
        scim.DefaultRequestHeaders.Add("X-Api-Key", IdentityFactory.ApiKey);
        Assert.Equal(HttpStatusCode.BadRequest, (await scim.PostAsJsonAsync("/scim/v2/Users", new { userName = "scim-nomail" })).StatusCode);
        // A directory that sends the address as userName (an UPN): the address, no user name.
        var upn = await scim.PostAsJsonAsync("/scim/v2/Users", new { userName = "upn.person@example.test", displayName = "UPN Person" });
        Assert.Equal(HttpStatusCode.Created, upn.StatusCode);
        var created = JsonDocument.Parse(await upn.Content.ReadAsStringAsync()).RootElement;
        Assert.Equal("upn.person@example.test", created.GetProperty("userName").GetString());
        Assert.Equal("upn.person@example.test", created.GetProperty("emails")[0].GetProperty("value").GetString());
        Assert.Null((await users.GetByEmailAsync("upn.person@example.test"))!.Username);
    }

    [Fact]
    public async Task Without_user_names_only_the_address_signs_in()
    {
        await OidcKit.PersonAsync(_site, "named-nina", "nina@example.test");
        using var scope = _site.Services.CreateScope();
        var config = scope.ServiceProvider.GetRequiredService<SystemConfigService>();
        var settings = await config.GetAsync();
        settings.AllowUsernameSignIn = false;
        Assert.Empty(await config.SaveAsync(settings));
        try
        {
            var auth = scope.ServiceProvider.GetRequiredService<AuthService>();
            Assert.Null(await auth.FindAsync("named-nina"));
            var refused = await auth.AuthenticateAsync("named-nina", OidcKit.Password);
            Assert.False(refused.Succeeded);
            Assert.Equal("Wrong e-mail or password.", refused.Error);
            Assert.True((await auth.AuthenticateAsync("nina@example.test", OidcKit.Password)).Succeeded);

            // The field says so.
            var form = await _site.Browser().GetStringAsync("/Account/Login");
            Assert.Contains(">E-mail<", form);
            Assert.DoesNotContain("E-mail or username", form);
        }
        finally
        {
            settings = await config.GetAsync();
            settings.AllowUsernameSignIn = true;
            await config.SaveAsync(settings);
        }

        Assert.Contains("E-mail or username", await _site.Browser().GetStringAsync("/Account/Login"));
    }

    [Fact]
    public async Task The_login_hint_of_the_app_fills_in_the_field_and_a_wrong_sign_in_names_both()
    {
        await OidcKit.RegisterAsync(_site, "kit-hint");
        var (_, challenge) = OidcKit.Pkce();
        var browser = _site.Browser();
        var login = (await browser.GetAsync(OidcKit.Authorize("kit-hint", challenge, "&login_hint=" + Uri.EscapeDataString("hint.person@example.test")))).Headers.Location!.OriginalString;
        var form = await browser.GetStringAsync(login);
        Assert.Contains("value=\"hint.person@example.test\"", form);

        var wrong = await browser.PostAsync(login, new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = OidcKit.AntiforgeryToken(form),
            ["Input.Username"] = "hint.person@example.test",
            ["Input.Password"] = "wrong-password",
        }));
        Assert.Contains("Wrong e-mail, username or password.", await wrong.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task An_account_without_an_address_is_listed_and_its_owner_adds_one()
    {
        // An account from before the address was required (the migration leaves it without one).
        long id;
        using (var scope = _site.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<MatIdentityDbContext>();
            var hasher = scope.ServiceProvider.GetRequiredService<MatIdentity.Core.Security.IPasswordHasher>();
            var old = new User { Subject = Guid.NewGuid().ToString(), Username = "old-otto", DisplayName = "Old Otto", PasswordHash = hasher.Hash(OidcKit.Password) };
            db.Users.Add(old);
            await db.SaveChangesAsync();
            id = old.Id;
        }

        var admin = await _site.AdminAsync();
        Assert.Contains("no e-mail address", await admin.GetStringAsync("/Users"));
        Assert.Contains("old-otto", await admin.GetStringAsync("/Users?email=missing"));

        // At the sign-in the account page asks for the address, once, and "Later" goes on.
        var browser = _site.Browser();
        var next = await IdentityFactory.SignInAsync(browser, "/Account/Login", "old-otto", OidcKit.Password);
        Assert.StartsWith("/Account/Profile", next);
        var page = await browser.GetStringAsync(next);
        Assert.Contains("Your account has no e-mail address.", page);
        var added = await browser.PostAsync(next.Replace("/Account/Profile?", "/Account/Profile?handler=AddEmail&", StringComparison.Ordinal), new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = OidcKit.AntiforgeryToken(page),
            ["email"] = "otto@example.test",
        }));
        Assert.Equal(HttpStatusCode.Redirect, added.StatusCode);

        using (var scope = _site.Services.CreateScope())
        {
            var user = (await scope.ServiceProvider.GetRequiredService<UserService>().GetAsync(id))!;
            Assert.Equal("otto@example.test", user.Email);
            Assert.False(user.EmailVerified);
        }

        // An administrator marks an address as confirmed.
        var confirm = await IdentityFactory.PostFormAsync(admin, $"/Users/Edit?id={id}", new() { ["id"] = id.ToString() }, $"/Users/Edit?id={id}&handler=ConfirmEmail");
        Assert.Equal(HttpStatusCode.Redirect, confirm.StatusCode);
        using (var scope = _site.Services.CreateScope())
        {
            Assert.True((await scope.ServiceProvider.GetRequiredService<UserService>().GetAsync(id))!.EmailVerified);
        }
    }

    [Fact]
    public async Task The_migration_brings_old_accounts_into_the_rules()
    {
        // The statements of the migration on a table of before: the cases of a user name with "@", Bob/bob, an address twice.
        using var connection = new SqliteConnection("Data Source=:memory:");
        await connection.OpenAsync();
        await ExecAsync(connection, "CREATE TABLE \"User\" (\"Id\" INTEGER PRIMARY KEY, \"Subject\" TEXT, \"Username\" TEXT NULL, \"Email\" TEXT NULL, \"EmailVerified\" INTEGER NOT NULL DEFAULT 1, \"UpdateState\" INTEGER NOT NULL DEFAULT 1);");
        await ExecAsync(connection, """
            INSERT INTO "User" ("Id", "Subject", "Username", "Email") VALUES
              (1, 's1', 'anna@example.test', 'Anna@Example.test'),
              (2, 's2', 'bert@example.test', NULL),
              (3, 's3', 'carl', 'carl@example.test'),
              (4, 's4', 'carl@example.test', NULL),
              (5, 's5', 'Bob', 'bob@example.test'),
              (6, 's6', 'bob', 'bob2@example.test'),
              (7, 's7', 'dora', 'dup@example.test'),
              (8, 's8', 'dirk', 'DUP@example.test'),
              (9, 's9', 'eve', '  ');
            """);
        foreach (var statement in UserIndexes.Normalize.Append(UserIndexes.CreateUsername).Append(UserIndexes.CreateEmail))
        {
            await ExecAsync(connection, statement);
        }

        var rows = new Dictionary<long, (string? Username, string? Email)>();
        await using (var command = connection.CreateCommand())
        {
            command.CommandText = "SELECT \"Id\", \"Username\", \"Email\" FROM \"User\"";
            await using var reader = await command.ExecuteReaderAsync();
            while (await reader.ReadAsync())
            {
                rows[reader.GetInt64(0)] = (reader.IsDBNull(1) ? null : reader.GetString(1), reader.IsDBNull(2) ? null : reader.GetString(2));
            }
        }

        Assert.Equal((null, "Anna@Example.test"), rows[1]);           // its own address: the user name goes
        Assert.Equal((null, "bert@example.test"), rows[2]);           // no address yet: the user name becomes it
        Assert.Equal(("carl_example.test", null), rows[4]);           // somebody else's address: never a user name, never an address
        Assert.Equal(("bob-6", "bob2@example.test"), rows[6]);        // Bob was first
        Assert.Equal(("dirk", null), rows[8]);                       // the address of dora was first
        Assert.Equal(("eve", null), rows[9]);                        // an empty address is none
        Assert.All(rows.Values, r => Assert.DoesNotContain('@', r.Username ?? string.Empty));
    }

    private static async Task ExecAsync(SqliteConnection connection, string sql)
    {
        await using var command = connection.CreateCommand();
        command.CommandText = sql;
        await command.ExecuteNonQueryAsync();
    }
}
