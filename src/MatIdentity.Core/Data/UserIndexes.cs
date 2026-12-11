using Microsoft.EntityFrameworkCore;

namespace MatIdentity.Core.Data;

/// <summary>
/// The two indexes that keep the user name and the e-mail address unique without regard to case (<c>lower(...)</c>, among the rows that are not deleted). EF Core cannot
/// describe an index on an expression, so they live here: the migration <c>LoginEmailNormalize</c> makes them, and <see cref="EnsureAsync"/> makes them again at every
/// start, because EF Core rebuilds a SQLite table for some changes of a column and then knows only the indexes of its model.
/// </summary>
public static class UserIndexes
{
    public const string UsernameIndex = "IX_User_Username_Lower";

    public const string EmailIndex = "IX_User_Email_Lower";

    public static readonly string CreateUsername =
        $"CREATE UNIQUE INDEX IF NOT EXISTS \"{UsernameIndex}\" ON \"User\" (lower(\"Username\")) WHERE \"UpdateState\" <> 0 AND \"Username\" IS NOT NULL;";

    public static readonly string CreateEmail =
        $"CREATE UNIQUE INDEX IF NOT EXISTS \"{EmailIndex}\" ON \"User\" (lower(\"Email\")) WHERE \"UpdateState\" <> 0 AND \"Email\" IS NOT NULL;";

    /// <summary>
    /// Brings the accounts of an older MatIdentity into the rules before the indexes are made (docs/ARCHITECTURE.md "E-mail and user name"), in this order:
    /// an empty address is none; a user name with an "@" that is the person's own address goes (the address signs in); one with an "@" of a person without an address
    /// becomes their address (unconfirmed) when nobody else has it; any other "@" becomes "_" (it can no longer be taken for somebody's address); a user name or an
    /// address that is the same as an older account's without regard to case gets the id appended, the address is dropped (an administrator adds one under People).
    /// </summary>
    public static readonly string[] Normalize =
    [
        "UPDATE \"User\" SET \"Email\" = NULL WHERE \"Email\" IS NOT NULL AND trim(\"Email\") = '';",
        "UPDATE \"User\" SET \"Email\" = trim(\"Email\") WHERE \"Email\" IS NOT NULL;",
        "UPDATE \"User\" SET \"Username\" = NULL WHERE \"Username\" LIKE '%@%' AND \"Email\" IS NOT NULL AND lower(\"Email\") = lower(\"Username\");",
        "UPDATE \"User\" SET \"Email\" = \"Username\", \"EmailVerified\" = 0, \"Username\" = NULL WHERE \"Username\" LIKE '%@%' AND \"Email\" IS NULL AND \"UpdateState\" <> 0 " +
            "AND NOT EXISTS (SELECT 1 FROM \"User\" o WHERE o.\"Id\" <> \"User\".\"Id\" AND o.\"UpdateState\" <> 0 " +
            "AND (lower(o.\"Email\") = lower(\"User\".\"Username\") OR lower(o.\"Username\") = lower(\"User\".\"Username\")));",
        "UPDATE \"User\" SET \"Username\" = replace(\"Username\", '@', '_') WHERE \"Username\" LIKE '%@%';",
        "UPDATE \"User\" SET \"Username\" = \"Username\" || '-' || \"Id\" WHERE \"Username\" IS NOT NULL AND \"UpdateState\" <> 0 " +
            "AND EXISTS (SELECT 1 FROM \"User\" o WHERE o.\"Id\" < \"User\".\"Id\" AND o.\"UpdateState\" <> 0 AND lower(o.\"Username\") = lower(\"User\".\"Username\"));",
        "UPDATE \"User\" SET \"Email\" = NULL, \"EmailVerified\" = 0 WHERE \"Email\" IS NOT NULL AND \"UpdateState\" <> 0 " +
            "AND EXISTS (SELECT 1 FROM \"User\" o WHERE o.\"Id\" < \"User\".\"Id\" AND o.\"UpdateState\" <> 0 AND lower(o.\"Email\") = lower(\"User\".\"Email\"));",
    ];

    /// <summary>Makes the indexes when they are missing (an EF Core rebuild of the table dropped them).</summary>
    public static async Task EnsureAsync(MatIdentityDbContext db, CancellationToken ct = default)
    {
        await db.Database.ExecuteSqlRawAsync(CreateUsername, ct);
        await db.Database.ExecuteSqlRawAsync(CreateEmail, ct);
    }
}
