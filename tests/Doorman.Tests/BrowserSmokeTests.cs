using Doorman.Identity;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Playwright;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Doorman.Tests;

/// <summary>Real Chromium against a real Kestrel host: proves the CSP (incl. form-action on the login redirect) doesn't break sign-in.</summary>
public class BrowserSmokeTests : IClassFixture<DoormanFactory>
{
    private readonly DoormanFactory _f;
    public BrowserSmokeTests(DoormanFactory f) => _f = f;

    [Fact]
    public async Task Sign_in_lands_on_the_test_app()
    {
        // The test App: a minimal host that answers on its callback.
        var testApp = WebApplication.CreateSlimBuilder();
        testApp.Configuration["urls"] = "http://127.0.0.1:0";
        await using var appHost = testApp.Build();
        appHost.MapGet("/callback", () => "app");
        await appHost.StartAsync(TestContext.Current.CancellationToken);
        var AppOrigin = appHost.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.First().TrimEnd('/');

        _f.UseKestrel(0);
        _f.StartServer();
        using (var scope = _f.Services.CreateScope())
        {
            var sp = scope.ServiceProvider;
            Assert.True((await sp.GetRequiredService<UserManager<DoormanUser>>().CreateAsync(new DoormanUser { UserName = "alice" }, "correct horse battery")).Succeeded);
            await sp.GetRequiredService<IOpenIddictApplicationManager>().CreateAsync(new OpenIddictApplicationDescriptor
            {
                ClientId = "smoke", ClientType = ClientTypes.Public, RedirectUris = { new Uri(AppOrigin + "/callback") },
                Permissions = { Permissions.Endpoints.Authorization, Permissions.Endpoints.Token, Permissions.GrantTypes.AuthorizationCode,
                    Permissions.ResponseTypes.Code, Permissions.Scopes.Profile },
            });
            var grants = sp.GetRequiredService<GrantService>();
            await grants.CreateRoleAsync("smoke", "USER", "test");
            await grants.SetGrantAsync((await sp.GetRequiredService<UserManager<DoormanUser>>().FindByNameAsync("alice"))!.Id, "smoke", "USER", "test");
        }

        var server = _f.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.First().TrimEnd('/');

        using var pw = await Playwright.CreateAsync();
        await using var browser = await pw.Chromium.LaunchAsync();
        var page = await browser.NewPageAsync();
        var violations = new List<string>();
        page.Console += (_, m) => { if (m.Text.Contains("Content Security Policy")) violations.Add(m.Text); };

        await page.GotoAsync($"{server}/connect/authorize?client_id=smoke&response_type=code&scope=openid%20profile" +
            $"&redirect_uri={Uri.EscapeDataString(AppOrigin + "/callback")}&state=s&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256");
        await page.FillAsync("input[name=Username]", "alice");
        await page.FillAsync("input[name=Password]", "correct horse battery");
        await page.ClickAsync("button[type=submit]");
        await page.WaitForURLAsync(AppOrigin + "/callback?**");

        Assert.Contains("code=", page.Url);
        Assert.Empty(violations);
    }
}
