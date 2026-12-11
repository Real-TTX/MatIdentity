using MatIdentity.Core.Data;
using MatIdentity.Core.Entities;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

namespace MatIdentity.Tests;

/// <summary>
/// A database of a MatIdentity from before the e-mail address was required (user names with "@", Bob and bob, an address twice) migrates to the rules: the table is
/// rebuilt for the optional user name first, then the data is put right and the indexes on lower(...) are made.
/// </summary>
public class MigrationUpgradeTests
{
    [Fact]
    public async Task Old_accounts_come_through_the_migration_into_the_rules()
    {
        var file = Path.Combine(Path.GetTempPath(), "matidentity-upgrade-" + Guid.NewGuid().ToString("N") + ".db");
        try
        {
            await using (var old = Context(file))
            {
                await old.GetService<IMigrator>().MigrateAsync("20261126230552_ClientBranding");
                old.Users.AddRange(
                    Person("anna@example.test", "Anna@Example.test"),
                    Person("bert@example.test", null),
                    Person("carl", "carl@example.test"),
                    Person("carl@example.test", null),
                    Person("Bob", "bob@example.test"),
                    Person("bob", "bob2@example.test"),
                    Person("dora", "dup@example.test"),
                    Person("dirk", "DUP@example.test"));
                await old.SaveChangesAsync();
            }

            await using var db = Context(file);
            await db.Database.MigrateAsync();
            Assert.Empty(await db.Database.GetPendingMigrationsAsync());

            var people = await db.Users.AsNoTracking().OrderBy(u => u.Id).Select(u => new { u.Username, u.Email }).ToListAsync();
            Assert.Equal(new { Username = (string?)null, Email = (string?)"Anna@Example.test" }, people[0]);
            Assert.Equal(new { Username = (string?)null, Email = (string?)"bert@example.test" }, people[1]);
            Assert.Equal(new { Username = (string?)"carl_example.test", Email = (string?)null }, people[3]);
            Assert.Equal("bob-6", people[5].Username);
            Assert.Null(people[7].Email);
            Assert.All(people, p => Assert.DoesNotContain('@', p.Username ?? string.Empty));

            // The indexes are there after the rebuild of the table.
            var indexes = await db.Database.SqlQueryRaw<string>("SELECT name AS \"Value\" FROM sqlite_master WHERE type = 'index' AND tbl_name = 'User'").ToListAsync();
            Assert.Contains(UserIndexes.UsernameIndex, indexes);
            Assert.Contains(UserIndexes.EmailIndex, indexes);
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            File.Delete(file);
        }
    }

    private static User Person(string username, string? email)
        => new() { Subject = Guid.NewGuid().ToString(), Username = username, DisplayName = username, Email = email, PasswordHash = "x" };

    private static MatIdentityDbContext Context(string file)
        => new(new DbContextOptionsBuilder<MatIdentityDbContext>().UseSqlite("Data Source=" + file).Options, new SystemCurrentUserAccessor());
}
