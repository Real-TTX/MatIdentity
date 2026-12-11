using MatIdentity.Core.Configuration;
using MatIdentity.Core.Data;
using MatIdentity.Core.Entities;
using Microsoft.EntityFrameworkCore;

namespace MatIdentity.Core.Auth;

/// <summary>
/// Whether a person has to use a second step, and whether an app asks for one. A person has to when the setting says so for everybody, or for the administrators
/// and the person is one, or when a group they are in asks for it (<see cref="Group.RequireMfa"/>), or (for one app) when the rules of the app ask for it
/// (<see cref="AppPolicy.RequireMfa"/>). They can when they have an authenticator app, a security key or a passkey (<see cref="TwoFactorService.NeedsSecondStepAsync"/>):
/// from then on every password sign-in asks for it. Someone who has to but cannot is held at the page for setting one up (<c>MfaEnrolmentGuardMiddleware</c>, and
/// <c>/connect/authorize</c> for an app that asks).
/// </summary>
public sealed class MfaPolicyService
{
    private readonly MatIdentityDbContext _db;
    private readonly SystemConfigService _config;
    private readonly TwoFactorService _twoFactor;

    public MfaPolicyService(MatIdentityDbContext db, SystemConfigService config, TwoFactorService twoFactor)
    {
        _db = db;
        _config = config;
        _twoFactor = twoFactor;
    }

    /// <summary>A second step is required of this person by the setting or by one of their groups (for every app and for MatIdentity itself).</summary>
    public async Task<bool> IsRequiredAsync(User user, CancellationToken ct = default)
    {
        var scope = (await _config.GetAsync(ct)).MfaRequired;
        if (scope == MfaScope.Everyone || (scope == MfaScope.Admins && user.Role == UserRole.Admin))
        {
            return true;
        }

        return await _db.GroupMembers.AnyAsync(m => m.UserId == user.Id && m.Group!.RequireMfa, ct);
    }

    /// <summary>The app asks for a sign-in with a second step (its rules: "This app requires a second step").</summary>
    public Task<bool> AppRequiresAsync(string? clientId, CancellationToken ct = default)
        => string.IsNullOrEmpty(clientId) ? Task.FromResult(false) : _db.AppPolicies.AnyAsync(p => p.ClientId == clientId && p.RequireMfa, ct);

    /// <summary>A second step is required (generally, or by the app <paramref name="clientId"/>) and the person has none yet: they set one up before anything else.</summary>
    public async Task<bool> MustSetUpAsync(User user, string? clientId = null, CancellationToken ct = default)
        => (await IsRequiredAsync(user, ct) || await AppRequiresAsync(clientId, ct)) && !await _twoFactor.NeedsSecondStepAsync(user, ct);
}
