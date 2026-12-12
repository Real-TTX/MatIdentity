using MatIdentity.Core.Data;
using MatIdentity.Core.Entities;
using Microsoft.Data.Sqlite;
using System.Data.Common;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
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

    [Fact]
    public async Task An_update_that_fails_in_the_middle_is_put_back_and_runs_again()
    {
        var file = await OldDatabaseAsync();
        try
        {
            // The rebuild of the table User fails once: the part before it is committed already (it cannot share a transaction with PRAGMA foreign_keys).
            var failing = new FailingCommand("DROP TABLE \"User\"", times: 1);
            await using (var db = Context(file, failing))
            {
                await new DatabaseService(db).MigrateAsync();
                Assert.Empty(await db.Database.GetPendingMigrationsAsync());
            }

            Assert.Equal(1, failing.Failed);
            await AssertDataKeptAsync(file);
            Assert.False(File.Exists(file + DatabaseService.BackupSuffix));
        }
        finally
        {
            Delete(file);
        }
    }

    [Fact]
    public async Task An_update_that_keeps_failing_leaves_the_database_as_it_was()
    {
        var file = await OldDatabaseAsync();
        try
        {
            await using (var db = Context(file, new FailingCommand("DROP TABLE \"User\"", times: int.MaxValue)))
            {
                await Assert.ThrowsAsync<InvalidOperationException>(() => new DatabaseService(db).MigrateAsync());
            }

            await using (var db = Context(file))
            {
                Assert.Equal("20261126230552_ClientBranding", (await db.Database.GetAppliedMigrationsAsync()).Last());
                Assert.Equal(2, await db.Database.SqlQueryRaw<int>("SELECT count(*) AS \"Value\" FROM \"UserSession\"").SingleAsync());
            }

            Assert.True(File.Exists(file + DatabaseService.BackupSuffix));

            // The next start (the cause gone) updates it.
            await using (var db = Context(file))
            {
                await new DatabaseService(db).MigrateAsync();
                Assert.Empty(await db.Database.GetPendingMigrationsAsync());
            }

            await AssertDataKeptAsync(file);
            Assert.False(File.Exists(file + DatabaseService.BackupSuffix));
        }
        finally
        {
            Delete(file);
        }
    }

    [Fact]
    public async Task A_process_stopped_in_the_middle_of_an_update_is_repaired_at_the_next_start()
    {
        var file = await OldDatabaseAsync();
        try
        {
            // What DatabaseService writes before the update, then a migration that stops after its first part (as a process that is killed).
            await using (var db = Context(file))
            {
                await db.Database.ExecuteSqlRawAsync("VACUUM INTO {0}", [file + DatabaseService.BackupSuffix]);
            }

            await using (var db = Context(file, new FailingCommand("DROP TABLE \"User\"", times: int.MaxValue)))
            {
                await Assert.ThrowsAnyAsync<Exception>(() => db.Database.MigrateAsync());
            }

            // Plain migrations can no longer bring this database forward: the first part is in, its history row is not.
            await using (var db = Context(file))
            {
                await Assert.ThrowsAnyAsync<Exception>(() => db.Database.MigrateAsync());
            }

            await using (var db = Context(file))
            {
                await new DatabaseService(db).MigrateAsync();
                Assert.Empty(await db.Database.GetPendingMigrationsAsync());
            }

            await AssertDataKeptAsync(file);
            Assert.False(File.Exists(file + DatabaseService.BackupSuffix));
        }
        finally
        {
            Delete(file);
        }
    }

    [Fact]
    public async Task A_new_database_and_an_up_to_date_one_get_no_copy()
    {
        var file = Path.Combine(Path.GetTempPath(), "matidentity-upgrade-" + Guid.NewGuid().ToString("N") + ".db");
        try
        {
            await using var db = Context(file);
            await new DatabaseService(db).MigrateAsync();
            Assert.False(File.Exists(file + DatabaseService.BackupSuffix));
            await new DatabaseService(db).MigrateAsync();
            Assert.False(File.Exists(file + DatabaseService.BackupSuffix));
        }
        finally
        {
            Delete(file);
        }
    }

    /// <summary>A database of before the e-mail rules with two people and a session of each (sessions hang on the table User by a cascade).</summary>
    private static async Task<string> OldDatabaseAsync()
    {
        var file = Path.Combine(Path.GetTempPath(), "matidentity-upgrade-" + Guid.NewGuid().ToString("N") + ".db");
        await using var old = Context(file);
        await old.GetService<IMigrator>().MigrateAsync("20261126230552_ClientBranding");
        var anna = Person("anna", "anna@example.test");
        var bert = Person("bert@example.test", null);
        old.Users.AddRange(anna, bert);
        await old.SaveChangesAsync();
        foreach (var person in new[] { anna, bert })
        {
            await old.Database.ExecuteSqlRawAsync(
                "INSERT INTO \"UserSession\" (\"Token\", \"UserId\", \"ExpiresAt\", \"LastSeenAt\", \"CreateDate\", \"CreateUserId\", \"UpdateDate\", \"UpdateUserId\", \"UpdateState\") VALUES ({0}, {1}, {2}, {2}, {2}, 0, {2}, 0, 1)",
                [Guid.NewGuid().ToString(), person.Id, DateTime.UtcNow.AddDays(1)]);
        }

        return file;
    }

    private static async Task AssertDataKeptAsync(string file)
    {
        await using var db = Context(file);
        var people = await db.Users.AsNoTracking().OrderBy(u => u.Id).Select(u => new { u.Username, u.Email }).ToListAsync();
        Assert.Equal(2, people.Count);
        Assert.Equal(new { Username = (string?)"anna", Email = (string?)"anna@example.test" }, people[0]);
        Assert.Equal(new { Username = (string?)null, Email = (string?)"bert@example.test" }, people[1]);
        Assert.Equal(2, await db.UserSessions.CountAsync());
        var indexes = await db.Database.SqlQueryRaw<string>("SELECT name AS \"Value\" FROM sqlite_master WHERE type = 'index' AND tbl_name = 'User'").ToListAsync();
        Assert.Contains(UserIndexes.EmailIndex, indexes);
        Assert.Equal(0, await db.Database.SqlQueryRaw<int>("SELECT count(*) AS \"Value\" FROM pragma_foreign_key_check").SingleAsync());
    }

    private static void Delete(string file)
    {
        SqliteConnection.ClearAllPools();
        foreach (var path in new[] { file, file + DatabaseService.BackupSuffix, file + "-wal", file + "-shm" })
        {
            File.Delete(path);
        }
    }

    private static User Person(string username, string? email)
        => new() { Subject = Guid.NewGuid().ToString(), Username = username, DisplayName = username, Email = email, PasswordHash = "x" };

    private static MatIdentityDbContext Context(string file, IInterceptor? interceptor = null)
    {
        var options = new DbContextOptionsBuilder<MatIdentityDbContext>().UseSqlite("Data Source=" + file)
            .ConfigureWarnings(w => w.Ignore(RelationalEventId.NonTransactionalMigrationOperationWarning));
        if (interceptor is not null)
        {
            options.AddInterceptors(interceptor);
        }

        return new(options.Options, new SystemCurrentUserAccessor());
    }

    /// <summary>Fails the commands that contain a text, a number of times (a step of a migration that breaks).</summary>
    private sealed class FailingCommand(string text, int times) : DbCommandInterceptor
    {
        public int Failed { get; private set; }

        public override ValueTask<InterceptionResult<int>> NonQueryExecutingAsync(
            DbCommand command, CommandEventData eventData, InterceptionResult<int> result, CancellationToken cancellationToken = default)
        {
            if (command.CommandText.Contains(text, StringComparison.Ordinal) && Failed < times)
            {
                Failed++;
                throw new InvalidOperationException("Stopped in the middle of the migration.");
            }

            return base.NonQueryExecutingAsync(command, eventData, result, cancellationToken);
        }
    }
}
