using System.ComponentModel.DataAnnotations;
using MatIdentity.Core.Auth;
using MatIdentity.Core.Entities;
using MatIdentity.Core.Users;
using MatIdentity.Web.Infrastructure;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace MatIdentity.Web.Pages;

/// <summary>
/// First start: creates the first administrator and signs them in, then shows the apps (the next step is to add one). Reachable only
/// while the database has no users (see <see cref="SetupGuardMiddleware"/>).
/// </summary>
[AllowAnonymous]
public class SetupModel : PageModel
{
    private readonly UserService _users;
    private readonly SessionService _sessions;
    private readonly SetupState _state;

    public SetupModel(UserService users, SessionService sessions, SetupState state)
    {
        _users = users;
        _sessions = sessions;
        _state = state;
    }

    [BindProperty]
    public InputModel Input { get; set; } = new();

    public string? ErrorMessage { get; private set; }

    public class InputModel
    {
        /// <summary>Optional: a short name to sign in with besides the e-mail address (never with an "@").</summary>
        public string? Username { get; set; }

        [StringLength(256)]
        public string? DisplayName { get; set; } = "Administrator";

        [Required(ErrorMessage = "Please enter your e-mail address.")]
        [StringLength(256)]
        [EmailAddress(ErrorMessage = "Please enter a valid e-mail address.")]
        public string? Email { get; set; }

        [Required(ErrorMessage = "Please choose a password.")]
        [MinLength(8, ErrorMessage = "Use at least 8 characters.")]
        [DataType(DataType.Password)]
        public string Password { get; set; } = string.Empty;

        [DataType(DataType.Password)]
        [Compare(nameof(Password), ErrorMessage = "The passwords do not match.")]
        public string ConfirmPassword { get; set; } = string.Empty;
    }

    public async Task<IActionResult> OnGetAsync()
        => await AlreadyDoneAsync() ? RedirectToPage("/Index") : Page();

    public async Task<IActionResult> OnPostAsync()
    {
        // Guard against a second admin being created once the setup is done.
        if (await AlreadyDoneAsync())
        {
            return RedirectToPage("/Index");
        }

        if (MatIdentity.Core.Users.PasswordPolicy.Check(Input.Password, MatIdentity.Core.Users.PasswordPolicy.Floor, Input.Username, Input.Email) is { } weak)
        {
            ModelState.AddModelError("Input.Password", weak);
        }

        foreach (var (field, message) in await _users.CheckAccountAsync(Input.Username, Input.Email, null, HttpContext.RequestAborted))
        {
            var key = field == "username" ? "Input.Username" : "Input.Email";
            if (ModelState[key] is not { Errors.Count: > 0 })
            {
                ModelState.AddModelError(key, message);
            }
        }

        if (!ModelState.IsValid)
        {
            return Page();
        }

        var username = MatIdentity.Core.Users.AccountRules.NormalizeUsername(Input.Username);
        var user = await _users.CreateAsync(username, Input.DisplayName ?? username ?? "Administrator", Input.Email, Input.Password, UserRole.Admin, mustChangePassword: false, HttpContext.RequestAborted);
        _state.Completed = true;

        var session = await _sessions.CreateAsync(
            user.Id,
            Request.Headers.UserAgent.ToString(),
            HttpContext.Connection.RemoteIpAddress?.ToString(),
            HttpContext.RequestAborted);
        await HttpContext.SignInAsync(
            AuthConstants.CookieScheme,
            PrincipalFactory.Build(user, session.Token, [SignInFlow.Amr.Password]),
            new AuthenticationProperties { IsPersistent = true });

        // The next step is to add the first app.
        return RedirectToPage("/Apps/Index");
    }

    private async Task<bool> AlreadyDoneAsync()
        => _state.Completed || await _users.CountAsync(HttpContext.RequestAborted) > 0;
}
