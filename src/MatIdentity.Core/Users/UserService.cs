using MatIdentity.Core.Access;
using MatIdentity.Core.Data;
using MatIdentity.Core.Entities;
using MatIdentity.Core.Security;
using Microsoft.EntityFrameworkCore;

namespace MatIdentity.Core.Users;

/// <summary>CRUD and password management for the people of MatIdentity.</summary>
public sealed class UserService
{
    public const int MinPasswordLength = 8;

    private readonly MatIdentityDbContext _db;
    private readonly IPasswordHasher _passwordHasher;
    private readonly PermissionService? _permissions;

    public UserService(MatIdentityDbContext db, IPasswordHasher passwordHasher, PermissionService? permissions = null)
    {
        _db = db;
        _passwordHasher = passwordHasher;
        _permissions = permissions;
    }

    /// <summary>The person a SCIM client knows by <paramref name="externalId"/>.</summary>
    public Task<User?> GetByExternalIdAsync(string externalId, CancellationToken ct = default)
        => _db.Users.FirstOrDefaultAsync(u => u.ExternalId == externalId, ct);

    /// <summary>The person with this e-mail address (case does not matter).</summary>
    public Task<User?> GetByEmailAsync(string email, CancellationToken ct = default)
    {
        var normalized = email.Trim().ToLowerInvariant();
        return _db.Users.FirstOrDefaultAsync(u => u.Email != null && u.Email.ToLower() == normalized, ct);
    }

    /// <summary>Sets the id a SCIM client keeps for the person.</summary>
    public async Task SetExternalIdAsync(long id, string? externalId, CancellationToken ct = default)
    {
        if (await _db.Users.FirstOrDefaultAsync(u => u.Id == id, ct) is { } user)
        {
            user.ExternalId = string.IsNullOrWhiteSpace(externalId) ? null : externalId.Trim();
            await _db.SaveChangesAsync(ct);
        }
    }

    /// <summary>Changes the user name, or removes it (null); false when it breaks the rules (<see cref="AccountRules"/>) or another person has it.</summary>
    public async Task<bool> SetUsernameAsync(long id, string? username, CancellationToken ct = default)
    {
        var wanted = AccountRules.NormalizeUsername(username);
        if (AccountRules.CheckUsername(wanted) is not null || (wanted is not null && await UsernameExistsAsync(wanted, id, ct))
            || await _db.Users.FirstOrDefaultAsync(u => u.Id == id, ct) is not { } user)
        {
            return false;
        }

        user.Username = wanted;
        await _db.SaveChangesAsync(ct);
        return true;
    }

    /// <summary>
    /// Checks a user name and an e-mail address for an account (<paramref name="excludeId"/>: the account being changed): the rules and whether another person has
    /// either. The dictionary maps <c>username</c> / <c>email</c> to a message; empty = fine.
    /// </summary>
    public async Task<Dictionary<string, string>> CheckAccountAsync(string? username, string? email, long? excludeId = null, CancellationToken ct = default)
    {
        var errors = new Dictionary<string, string>();
        if (AccountRules.CheckUsername(username) is { } badName)
        {
            errors["username"] = badName;
        }
        else if (AccountRules.NormalizeUsername(username) is { } name && await UsernameExistsAsync(name, excludeId, ct))
        {
            errors["username"] = "This username is already taken.";
        }

        if (AccountRules.CheckEmail(email) is { } badMail)
        {
            errors["email"] = badMail;
        }
        else if (await EmailExistsAsync(email!, excludeId, ct))
        {
            errors["email"] = "Another person has this e-mail address.";
        }

        return errors;
    }

    public Task<List<User>> GetAllAsync(CancellationToken ct = default)
        => _db.Users.AsNoTracking().OrderBy(u => u.Username ?? u.Email).ToListAsync(ct);

    /// <summary>The accounts without an e-mail address (made before it was required): an administrator adds one under People.</summary>
    public Task<List<User>> ListWithoutEmailAsync(CancellationToken ct = default)
        => _db.Users.AsNoTracking().Where(u => u.Email == null || u.Email == string.Empty).OrderBy(u => u.Username).ToListAsync(ct);

    public Task<User?> GetAsync(long id, CancellationToken ct = default)
        => _db.Users.FirstOrDefaultAsync(u => u.Id == id, ct);

    /// <summary>The person behind the claim <c>sub</c> of a token.</summary>
    public Task<User?> GetBySubjectAsync(string subject, CancellationToken ct = default)
        => _db.Users.FirstOrDefaultAsync(u => u.Subject == subject, ct);

    /// <summary>The person with this user name (case does not matter).</summary>
    public Task<User?> GetByUsernameAsync(string username, CancellationToken ct = default)
    {
        var normalized = username.Trim().ToLowerInvariant();
        return _db.Users.FirstOrDefaultAsync(u => u.Username != null && u.Username.ToLower() == normalized, ct);
    }

    /// <summary>True when another person has this user name; case does not matter ("Bob" and "bob" are one name).</summary>
    public Task<bool> UsernameExistsAsync(string username, long? excludeId = null, CancellationToken ct = default)
    {
        var normalized = username.Trim().ToLowerInvariant();
        return _db.Users.AnyAsync(u => u.Username != null && u.Username.ToLower() == normalized && (excludeId == null || u.Id != excludeId), ct);
    }

    /// <summary>True when another person has this e-mail address (an app links accounts by it, so it must be unique; case does not matter).</summary>
    public async Task<bool> EmailExistsAsync(string email, long? excludeId = null, CancellationToken ct = default)
    {
        var normalized = email.Trim().ToLowerInvariant();
        return await _db.Users.AnyAsync(u => u.Email != null && u.Email.ToLower() == normalized && (excludeId == null || u.Id != excludeId), ct);
    }

    /// <summary>
    /// A new account. The e-mail address is required, the user name optional (<see cref="AccountRules"/>); both are unique without regard to case.
    /// Throws <see cref="AccountRuleException"/> when they break the rules: a page checks with <see cref="CheckAccountAsync"/> first.
    /// </summary>
    public async Task<User> CreateAsync(string? username, string displayName, string? email, string password, UserRole role, bool mustChangePassword = false, CancellationToken ct = default)
    {
        if (await CheckAccountAsync(username, email, null, ct) is { Count: > 0 } errors)
        {
            throw new AccountRuleException(errors);
        }

        var name = AccountRules.NormalizeUsername(username);
        var address = AccountRules.NormalizeEmail(email)!;
        var user = new User
        {
            Subject = Guid.NewGuid().ToString(),
            Username = name,
            DisplayName = string.IsNullOrWhiteSpace(displayName) ? name ?? address.Split('@')[0] : displayName.Trim(),
            Email = address,
            PasswordHash = _passwordHasher.Hash(password),
            Role = role,
            IsActive = true,
            MustChangePassword = mustChangePassword
        };

        _db.Users.Add(user);
        await _db.SaveChangesAsync(ct);
        return user;
    }

    public async Task<bool> UpdateAsync(long id, string displayName, string? email, UserRole role, bool isActive, string? newPassword, CancellationToken ct = default)
    {
        if (_permissions is null)
        {
            return await UpdateCoreAsync(id, displayName, email, role, isActive, newPassword, ct);
        }

        // Administrator or not, active or not: the apps hear of what changes for the person there.
        var done = false;
        await _permissions.WatchAsync(null, [id], async () => done = await UpdateCoreAsync(id, displayName, email, role, isActive, newPassword, ct), ct);
        return done;
    }

    private async Task<bool> UpdateCoreAsync(long id, string displayName, string? email, UserRole role, bool isActive, string? newPassword, CancellationToken ct)
    {
        var user = await _db.Users.FirstOrDefaultAsync(u => u.Id == id, ct);
        if (user is null)
        {
            return false;
        }

        // No address given (a SCIM change without one) keeps the one there is; a new one follows the rules and is unique.
        var newEmail = AccountRules.NormalizeEmail(email) ?? user.Email;
        if (newEmail is not null && !string.Equals(user.Email, newEmail, StringComparison.OrdinalIgnoreCase)
            && await CheckAccountAsync(null, newEmail, id, ct) is { Count: > 0 } errors)
        {
            throw new AccountRuleException(errors);
        }

        user.DisplayName = string.IsNullOrWhiteSpace(displayName) ? user.DisplayName : displayName.Trim();
        if (!string.Equals(user.Email, newEmail, StringComparison.OrdinalIgnoreCase))
        {
            // A new address is unconfirmed until its owner follows a link to it.
            user.EmailVerified = false;
        }

        user.Email = newEmail;
        user.Role = role;
        user.IsActive = isActive;
        if (isActive)
        {
            // An administrator who enables a registration confirms it.
            user.PendingRegistration = false;
        }

        if (!string.IsNullOrEmpty(newPassword))
        {
            user.PasswordHash = _passwordHasher.Hash(newPassword);
            user.MustChangePassword = false;
            user.FailedSignIns = 0;
            user.LockedUntil = null;
        }

        await _db.SaveChangesAsync(ct);
        return true;
    }

    public async Task<bool> DeleteAsync(long id, CancellationToken ct = default)
    {
        var user = await _db.Users.FirstOrDefaultAsync(u => u.Id == id, ct);
        if (user is null)
        {
            return false;
        }

        _db.Users.Remove(user); // soft delete
        await _db.SaveChangesAsync(ct);
        return true;
    }

    /// <summary>Sets a new password and clears the "must change" flag.</summary>
    public async Task<bool> ChangePasswordAsync(long id, string newPassword, CancellationToken ct = default)
    {
        var user = await _db.Users.FirstOrDefaultAsync(u => u.Id == id, ct);
        if (user is null)
        {
            return false;
        }

        user.PasswordHash = _passwordHasher.Hash(newPassword);
        user.MustChangePassword = false;
        user.FailedSignIns = 0;
        user.LockedUntil = null;
        await _db.SaveChangesAsync(ct);
        return true;
    }

    /// <summary>An account a person made themselves: disabled until the address is confirmed (<see cref="ActivateRegistrationAsync"/>).</summary>
    public async Task<User> RegisterAsync(string? username, string displayName, string email, string password, CancellationToken ct = default)
    {
        var user = await CreateAsync(username, displayName, email, password, UserRole.User, mustChangePassword: false, ct);
        user.IsActive = false;
        user.PendingRegistration = true;
        await _db.SaveChangesAsync(ct);
        return user;
    }

    /// <summary>The address of a registration is confirmed: the account works.</summary>
    public async Task ActivateRegistrationAsync(long id, CancellationToken ct = default)
    {
        if (await _db.Users.FirstOrDefaultAsync(u => u.Id == id && u.PendingRegistration, ct) is { } user)
        {
            user.PendingRegistration = false;
            user.IsActive = true;
            await _db.SaveChangesAsync(ct);
        }
    }

    /// <summary>Removes registrations whose address was not confirmed within <paramref name="days"/> days. Returns how many.</summary>
    public async Task<int> PruneUnconfirmedAsync(int days, CancellationToken ct = default)
    {
        var limit = DateTime.UtcNow.AddDays(-days);
        var stale = await _db.Users.Where(u => u.PendingRegistration && u.CreateDate < limit).ToListAsync(ct);
        _db.Users.RemoveRange(stale);
        await _db.SaveChangesAsync(ct);
        return stale.Count;
    }

    /// <summary>The person proved the address (a link in a mail to it), or an administrator marked it as confirmed (they know it is the person's).</summary>
    public async Task SetEmailVerifiedAsync(long id, CancellationToken ct = default)
    {
        if (await _db.Users.FirstOrDefaultAsync(u => u.Id == id, ct) is { } user)
        {
            user.EmailVerified = true;
            await _db.SaveChangesAsync(ct);
        }
    }

    /// <summary>
    /// A person whose account has no e-mail address yet (made before it was required) adds one: unconfirmed until they follow the link to it. The dictionary is
    /// empty when it was stored, else <c>email</c> and why not (the rules, another person has it, or the account has one already).
    /// </summary>
    public async Task<Dictionary<string, string>> AddMissingEmailAsync(long id, string? email, CancellationToken ct = default)
    {
        if (await _db.Users.FirstOrDefaultAsync(u => u.Id == id, ct) is not { } user || !string.IsNullOrEmpty(user.Email))
        {
            return new Dictionary<string, string> { ["email"] = "The account has an e-mail address; an administrator changes it." };
        }

        var errors = await CheckAccountAsync(null, email, id, ct);
        if (errors.Count == 0)
        {
            user.Email = AccountRules.NormalizeEmail(email);
            user.EmailVerified = false;
            await _db.SaveChangesAsync(ct);
        }

        return errors;
    }

    /// <summary>Stores the preferred theme (<c>system</c>, <c>light</c> or <c>dark</c>) of a user. Returns the user, or <c>null</c> if it does not exist.</summary>
    public async Task<User?> SetThemeAsync(long id, string theme, CancellationToken ct = default)
    {
        if (theme is not ("system" or "light" or "dark"))
        {
            throw new ArgumentException("Unknown theme: " + theme, nameof(theme));
        }

        var user = await _db.Users.FirstOrDefaultAsync(u => u.Id == id, ct);
        if (user is null)
        {
            return null;
        }

        user.Theme = theme;
        await _db.SaveChangesAsync(ct);
        return user;
    }

    public Task<int> CountAsync(CancellationToken ct = default)
        => _db.Users.CountAsync(ct);

    /// <summary>The number of active administrators: the last one cannot be demoted, disabled or deleted.</summary>
    public Task<int> CountActiveAdminsAsync(CancellationToken ct = default)
        => _db.Users.CountAsync(u => u.Role == UserRole.Admin && u.IsActive, ct);
}
