using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using OpenIddict.Abstractions;
using OpenIddict.Core;

namespace MatIdentity.Core.Clients;

/// <summary>
/// OpenIddict's manager of the apps, with one rule more: a native app that receives the sign-in on a loopback address (<c>http://127.0.0.1/signin</c>, registered
/// without a port) may use any port the system gives it (RFC 8252 7.3, <see cref="ClientRules.LoopbackMatches"/>). Every other address still has to match exactly.
/// </summary>
public sealed class LoopbackApplicationManager<TApplication> : OpenIddictApplicationManager<TApplication>
    where TApplication : class
{
    public LoopbackApplicationManager(
        IOpenIddictApplicationCache<TApplication> cache,
        ILogger<OpenIddictApplicationManager<TApplication>> logger,
        IOptionsMonitor<OpenIddictCoreOptions> options,
        IOpenIddictApplicationStore<TApplication> store)
        : base(cache, logger, options, store)
    {
    }

    public override async ValueTask<bool> ValidateRedirectUriAsync(TApplication application, string uri, CancellationToken cancellationToken = default)
    {
        if (await base.ValidateRedirectUriAsync(application, uri, cancellationToken))
        {
            return true;
        }

        foreach (var registered in await GetRedirectUrisAsync(application, cancellationToken))
        {
            if (ClientRules.LoopbackMatches(registered, uri))
            {
                return true;
            }
        }

        return false;
    }
}
