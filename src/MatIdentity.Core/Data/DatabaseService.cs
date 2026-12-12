using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace MatIdentity.Core.Data;

/// <summary>What the host asks of the database itself: bring it up to date at start, and whether it answers (the health check).</summary>
public sealed class DatabaseService
{
    /// <summary>The file next to the database that holds its state before an update (see <see cref="MigrateAsync"/>).</summary>
    public const string BackupSuffix = ".before-update";

    private readonly MatIdentityDbContext _db;
    private readonly ILogger<DatabaseService> _logger;

    public DatabaseService(MatIdentityDbContext db, ILogger<DatabaseService>? logger = null)
    {
        _db = db;
        _logger = logger ?? NullLogger<DatabaseService>.Instance;
    }

    /// <summary>
    /// Applies the migrations, then makes the indexes on lower(...) of the user name and the e-mail address that a rebuild of the table may have dropped.
    /// <para>
    /// Not every step of a migration can run in a transaction: SQLite switches its foreign keys off only outside one, and a rebuild of the table <c>User</c>
    /// (<c>LoginEmailAndMfa</c>) needs them off, else dropping the old table would delete every session, grant, membership, passkey and token by cascade. A migration
    /// like that commits in parts, and a process stopped between them leaves a database that no migration can bring forward. So before an update of a database that has
    /// data, a copy of it is written next to it (<see cref="BackupSuffix"/>); when the migrations fail, the copy is put back and they run once more (the case of a
    /// process stopped in the middle: the copy is still there at the next start). After a successful update the copy is removed.
    /// </para>
    /// </summary>
    public async Task MigrateAsync(CancellationToken ct = default)
    {
        var file = DatabaseFile();
        var backup = file is null ? null : file + BackupSuffix;
        if (backup is not null && !File.Exists(backup) && (await _db.Database.GetPendingMigrationsAsync(ct)).Any()
            && (await _db.Database.GetAppliedMigrationsAsync(ct)).Any())
        {
            await WriteBackupAsync(backup, ct);
        }

        try
        {
            await _db.Database.MigrateAsync(ct);
        }
        catch (Exception ex) when (ex is not OperationCanceledException && backup is not null && File.Exists(backup))
        {
            _logger.LogWarning(ex, "The update of the database failed; its state from before the update ({Backup}) is put back and the update runs once more.", backup);
            Restore(file!, backup);
            try
            {
                await _db.Database.MigrateAsync(ct);
            }
            catch (Exception again) when (again is not OperationCanceledException)
            {
                Restore(file!, backup);
                throw new InvalidOperationException(
                    $"The database could not be updated. It is as it was before the update; a copy of that state is {backup}.", again);
            }
        }

        await UserIndexes.EnsureAsync(_db, ct);
        if (backup is not null && File.Exists(backup))
        {
            SqliteConnection.ClearAllPools();
            File.Delete(backup);
        }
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

    /// <summary>The file of a SQLite database on disk, or null (another provider, in memory).</summary>
    private string? DatabaseFile()
    {
        if (!_db.Database.IsSqlite())
        {
            return null;
        }

        var source = new SqliteConnectionStringBuilder(_db.Database.GetConnectionString()).DataSource;
        return string.IsNullOrEmpty(source) || source == ":memory:" || source.StartsWith("file:", StringComparison.OrdinalIgnoreCase)
            ? null
            : Path.GetFullPath(source);
    }

    private async Task WriteBackupAsync(string backup, CancellationToken ct)
    {
        var partial = backup + ".part";
        File.Delete(partial);
        // VACUUM INTO writes a consistent copy through SQLite itself (also with a journal in WAL mode); the move makes it appear only when it is whole.
        await _db.Database.ExecuteSqlRawAsync("VACUUM INTO {0}", [partial], ct);
        File.Move(partial, backup, overwrite: true);
        _logger.LogInformation("Wrote the state of the database before the update to {Backup}.", backup);
    }

    private void Restore(string file, string backup)
    {
        _db.Database.CloseConnection();
        SqliteConnection.ClearAllPools();
        File.Copy(backup, file, overwrite: true);
        File.Delete(file + "-wal");
        File.Delete(file + "-shm");
        File.Delete(file + "-journal");
    }
}
