using Microsoft.EntityFrameworkCore;

namespace MatIdentity.Core.Data;

/// <summary>What the host asks of the database itself: bring it up to date at start, and whether it answers (the health check).</summary>
public sealed class DatabaseService
{
    private readonly MatIdentityDbContext _db;

    public DatabaseService(MatIdentityDbContext db)
    {
        _db = db;
    }

    /// <summary>Applies the migrations, then makes the indexes on lower(...) of the user name and the e-mail address that a rebuild of the table may have dropped.</summary>
    public async Task MigrateAsync(CancellationToken ct = default)
    {
        await _db.Database.MigrateAsync(ct);
        await UserIndexes.EnsureAsync(_db, ct);
    }

    /// <summary>Removes the migration lock of a process that was stopped while it migrated (see <see cref="MigrationLock"/>); returns whether there was one.</summary>
    public Task<bool> ReleaseStaleMigrationLockAsync(CancellationToken ct = default) => MigrationLock.ReleaseStaleAsync(_db.Database, ct);

    /// <summary>True when the database can be read.</summary>
    public async Task<bool> CanReadAsync(CancellationToken ct = default)
    {
        try
        {
            await _db.Database.ExecuteSqlRawAsync("SELECT 1", ct);
            return true;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return false;
        }
    }
}
