using System.Net;
using System.Net.Http.Json;
using System.Text.RegularExpressions;
using MatIdentity.Core.Auth;
using MatIdentity.Core.Entities;
using MatIdentity.Core.Security;
using MatIdentity.Core.Users;
using Microsoft.Extensions.DependencyInjection;

namespace MatIdentity.Tests;

/// <summary>
/// The code by e-mail, the way out of the second step when the phone or the key is not at hand: off by default, then only for a person with a second step and a
/// confirmed address, within the limits (one a minute, five an hour), once and only for the address it went to, wrong codes counted like the others.
/// </summary>
[Collection(TestCollection.Name)]
public sealed partial class EmailCodeTests
{
    private readonly IdentityFactory _site;

    public EmailCodeTests(IdentityFactory site)
    {
        _site = site;
    }

    [Fact]
    public async Task Off_by_default_nothing_is_offered()
    {
        await PersonWithAuthenticatorAsync("mail-off");
        var browser = _site.Browser();
        var next = await IdentityFactory.SignInAsync(browser, "/Account/Login", "mail-off@example.test", "Person-Pass-1");
        Assert.StartsWith("/Account/TwoFactor", next);
        Assert.DoesNotContain("data-email-code", await browser.GetStringAsync(next));

        var response = await IdentityFactory.PostFormAsync(browser, next, [], "/Account/TwoFactor?handler=SendCode");
        Assert.Contains("not offered", await response.Content.ReadAsStringAsync());
        Assert.Equal(0, _site.Mails.CountTo("mail-off@example.test"));
    }

    [Fact]
    public async Task The_code_of_the_mail_signs_in_once()
    {
        await AllowAsync(true);
        try
        {
            await PersonWithAuthenticatorAsync("mail-mia");
            var browser = _site.Browser();
            var next = await IdentityFactory.SignInAsync(browser, "/Account/Login?returnUrl=%2FAccount%2FProfile", "mail-mia@example.test", "Person-Pass-1");
            Assert.Contains("data-email-code", await browser.GetStringAsync(next));

            var sent = await SendCodeAsync(browser, next);
            Assert.Contains("We sent a code to m•••@example.test", sent);
            var mail = await _site.Mails.WaitForAsync("mail-mia@example.test", "your sign-in code");
            var code = CodeRegex().Match(mail.Subject).Groups[1].Value;
            Assert.Contains(code, mail.Text);

            // The code signs in and goes where the person wanted.
            var (status, _, location) = await PostCodeAsync(browser, next, code);
            Assert.Equal(HttpStatusCode.Redirect, status);
            Assert.Equal("/Account/Profile", location);
            Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync("/Account/Profile")).StatusCode);

            // Used up: the same code does not sign in a second time.
            var again = _site.Browser();
            var second = await IdentityFactory.SignInAsync(again, "/Account/Login", "mail-mia@example.test", "Person-Pass-1");
            var (againStatus, againBody, _) = await PostCodeAsync(again, second, code);
            Assert.Equal(HttpStatusCode.OK, againStatus);
            Assert.Contains("is not right", againBody);
        }
        finally
        {
            await AllowAsync(false);
        }
    }

    [Fact]
    public async Task One_code_a_minute_and_five_an_hour()
    {
        await AllowAsync(true);
        try
        {
            var user = await PersonWithAuthenticatorAsync("mail-max");
            var browser = _site.Browser();
            var next = await IdentityFactory.SignInAsync(browser, "/Account/Login", "mail-max@example.test", "Person-Pass-1");
            Assert.Contains("We sent a code", await SendCodeAsync(browser, next));
            Assert.Contains("a moment ago", await SendCodeAsync(browser, next));
            await _site.Mails.WaitForAsync("mail-max@example.test", "your sign-in code");
            Assert.Equal(1, _site.Mails.CountTo("mail-max@example.test"));

            // Four more within the hour (the earlier ones moved back a minute each time), then the limit.
            using (var scope = _site.Services.CreateScope())
            {
                var codes = scope.ServiceProvider.GetRequiredService<EmailCodeService>();
                var db = scope.ServiceProvider.GetRequiredService<MatIdentity.Core.Data.MatIdentityDbContext>();
                for (var i = 0; i < EmailCodeService.MaxPerHour - 1; i++)
                {
                    await MoveBackAsync(db, user.Id);
                    Assert.Equal(EmailCodeResult.Sent, await codes.SendAsync(user));
                }

                await MoveBackAsync(db, user.Id);
            }

            Assert.Contains("codes in the last hour", await SendCodeAsync(browser, next));
        }
        finally
        {
            await AllowAsync(false);
        }
    }

    [Fact]
    public async Task Only_with_a_second_step_and_a_confirmed_address_and_only_for_that_address()
    {
        await AllowAsync(true);
        try
        {
            using var scope = _site.Services.CreateScope();
            var codes = scope.ServiceProvider.GetRequiredService<EmailCodeService>();
            var users = scope.ServiceProvider.GetRequiredService<UserService>();

            // Without a second step there is nothing to replace.
            var plain = await users.CreateAsync("mail-plain", "mail-plain", "mail-plain@example.test", "Person-Pass-1", UserRole.User);
            await users.SetEmailVerifiedAsync(plain.Id);
            Assert.Equal(EmailCodeResult.NotOffered, await codes.SendAsync((await users.GetAsync(plain.Id))!));

            // An address nobody confirmed gets no code.
            var unconfirmed = await PersonWithAuthenticatorAsync("mail-unconfirmed", confirm: false);
            Assert.Equal(EmailCodeResult.NotOffered, await codes.SendAsync(unconfirmed));

            // A code sent before the address changed does not work for the new one.
            var moved = await PersonWithAuthenticatorAsync("mail-moved");
            Assert.Equal(EmailCodeResult.Sent, await codes.SendAsync(moved));
            var code = CodeRegex().Match((await _site.Mails.WaitForAsync("mail-moved@example.test", "your sign-in code")).Subject).Groups[1].Value;
            var db = scope.ServiceProvider.GetRequiredService<MatIdentity.Core.Data.MatIdentityDbContext>();
            var row = await db.Users.FindAsync(moved.Id);
            row!.Email = "mail-moved-new@example.test";
            await db.SaveChangesAsync();
            Assert.False(await codes.VerifyAsync(row, code));

            // Wrong length, letters: never right.
            Assert.False(await codes.VerifyAsync(row, "12345"));
            Assert.False(await codes.VerifyAsync(row, "abcdef"));
            Assert.Equal("a•••@example.test", EmailCodeService.Mask("anna@example.test"));
        }
        finally
        {
            await AllowAsync(false);
        }
    }

    [Fact]
    public async Task Wrong_codes_count_like_the_others()
    {
        await AllowAsync(true);
        try
        {
            await PersonWithAuthenticatorAsync("mail-wrong");
            var browser = _site.Browser();
            var next = await IdentityFactory.SignInAsync(browser, "/Account/Login", "mail-wrong@example.test", "Person-Pass-1");
            await SendCodeAsync(browser, next);
            await _site.Mails.WaitForAsync("mail-wrong@example.test", "your sign-in code");

            // Five wrong codes end the attempt: back to the password.
            for (var i = 0; i < 4; i++)
            {
                var (status, body, _) = await PostCodeAsync(browser, next, "000000");
                Assert.Equal(HttpStatusCode.OK, status);
                Assert.Contains("the code of the mail", body);
            }

            var (lastStatus, _, lastLocation) = await PostCodeAsync(browser, next, "000000");
            Assert.Equal(HttpStatusCode.Redirect, lastStatus);
            Assert.StartsWith("/Account/Login", lastLocation);
        }
        finally
        {
            await AllowAsync(false);
        }
    }

    [Fact]
    public async Task The_setting_is_in_the_api_and_on_the_page()
    {
        var values = await _site.Api().GetFromJsonAsync<System.Text.Json.JsonElement>("/api/configure");
        Assert.Contains("allowEmailCode", values.GetRawText());
        Assert.Equal(HttpStatusCode.BadRequest, (await _site.Api().PutAsJsonAsync("/api/configure", new { values = new { allowEmailCode = "yes" } })).StatusCode);
        var admin = await _site.AdminAsync();
        Assert.Contains("Input.AllowEmailCode", await admin.GetStringAsync("/Settings"));
    }

    private async Task AllowAsync(bool on)
        => Assert.Equal(HttpStatusCode.OK, (await _site.Api().PutAsJsonAsync("/api/configure", new { values = new { allowEmailCode = on } })).StatusCode);

    private async Task<User> PersonWithAuthenticatorAsync(string username, bool confirm = true)
    {
        using var scope = _site.Services.CreateScope();
        var users = scope.ServiceProvider.GetRequiredService<UserService>();
        var user = await users.CreateAsync(username, username, username + "@example.test", "Person-Pass-1", UserRole.User);
        var twoFactor = scope.ServiceProvider.GetRequiredService<TwoFactorService>();
        var secret = await twoFactor.BeginSetupAsync(user.Id);
        Assert.NotNull(await twoFactor.ConfirmSetupAsync(user.Id, Totp.Code(secret, Totp.StepOf(DateTimeOffset.UtcNow) - 1)));
        if (confirm)
        {
            await users.SetEmailVerifiedAsync(user.Id);
        }

        return (await users.GetAsync(user.Id))!;
    }

    /// <summary>The codes of a person seem a minute older (instead of waiting for the limit of one a minute).</summary>
    private static async Task MoveBackAsync(MatIdentity.Core.Data.MatIdentityDbContext db, long userId)
    {
        var id = userId;
        await Microsoft.EntityFrameworkCore.RelationalDatabaseFacadeExtensions.ExecuteSqlRawAsync(db.Database,
            "UPDATE \"AccountToken\" SET \"CreateDate\" = datetime(\"CreateDate\", '-61 seconds') WHERE \"UserId\" = {0} AND \"Purpose\" = 4", [id]);
    }

    private static async Task<string> SendCodeAsync(HttpClient browser, string page)
    {
        var response = await IdentityFactory.PostFormAsync(browser, page, [], "/Account/TwoFactor?handler=SendCode");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return WebUtility.HtmlDecode(await response.Content.ReadAsStringAsync());
    }

    private static async Task<(HttpStatusCode Status, string Body, string? Location)> PostCodeAsync(HttpClient browser, string page, string code)
    {
        var response = await IdentityFactory.PostFormAsync(browser, page, new Dictionary<string, string> { ["Code"] = code });
        return (response.StatusCode, WebUtility.HtmlDecode(await response.Content.ReadAsStringAsync()), response.Headers.Location?.OriginalString);
    }

    [GeneratedRegex(@"code (\d{6})")]
    private static partial Regex CodeRegex();
}
