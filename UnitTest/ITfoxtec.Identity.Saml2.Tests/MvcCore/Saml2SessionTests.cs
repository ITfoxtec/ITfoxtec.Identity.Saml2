using System.Security.Claims;
using ITfoxtec.Identity.Saml2.MvcCore;
using ITfoxtec.Identity.Saml2.MvcCore.Configuration;
using ITfoxtec.Identity.Saml2.Schemas;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Net.Http.Headers;

namespace ITfoxtec.Identity.Saml2.Tests.MvcCore
{
    public class Saml2SessionTests
    {
        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public async Task SessionCookieAuthenticatesTransformedPrincipalAndLogoutExpiresIt(bool useAsyncTransform)
        {
            var services = new ServiceCollection();
            services.AddLogging();
            services.AddDataProtection().UseEphemeralDataProtectionProvider();
            services.AddSaml2(cookieName: "SamlSession", cookieSecurePolicy: CookieSecurePolicy.Always);
            using var provider = services.BuildServiceProvider();
            using var loginScope = provider.CreateScope();
            var login = new DefaultHttpContext { RequestServices = loginScope.ServiceProvider };
            var config = new Saml2Configuration { Issuer = "urn:test:idp" };
            var response = new Saml2AuthnResponse(config)
            {
                ClaimsIdentity = new ClaimsIdentity(new[] { new Claim(ClaimTypes.NameIdentifier, "subject") }, "saml"),
                Destination = new Uri("https://sp.example.test/acs")
            };
            response.CreateSecurityToken("urn:test:sp");

            ClaimsPrincipal Transform(ClaimsPrincipal principal)
            {
                principal.AddIdentity(new ClaimsIdentity(new[] { new Claim(ClaimTypes.Role, "reader") }));
                return principal;
            }

            var signedIn = useAsyncTransform
                ? await response.CreateSessionAsync(login, isPersistent: true, claimsTransform: p => Task.FromResult(Transform(p)))
                : await response.CreateSession(login, isPersistent: true, claimsTransform: Transform);
            Assert.True(signedIn.IsInRole("reader"));
            var cookie = Assert.Single(login.Response.Headers["Set-Cookie"])!;
            Assert.StartsWith("SamlSession=", cookie);
            Assert.Contains("secure", cookie, StringComparison.OrdinalIgnoreCase);

            using var requestScope = provider.CreateScope();
            var next = new DefaultHttpContext { RequestServices = requestScope.ServiceProvider };
            next.Request.Headers["Cookie"] = cookie.Split(';')[0];
            var ticket = await next.AuthenticateAsync(Saml2Constants.AuthenticationScheme);
            Assert.True(ticket.Succeeded);
            Assert.Equal("subject", ticket.Principal!.FindFirst(ClaimTypes.NameIdentifier)!.Value);
            Assert.True(ticket.Principal.IsInRole("reader"));
            Assert.True(ticket.Properties!.IsPersistent);
            Assert.Equal(response.SecurityTokenValidTo.ToUnixTimeSeconds(), ticket.Properties.ExpiresUtc!.Value.ToUnixTimeSeconds());

            var logout = new Saml2LogoutRequest(config);
            Assert.Same(logout, await logout.DeleteSession(next));
            var expired = SetCookieHeaderValue.Parse(Assert.Single(next.Response.Headers["Set-Cookie"]));
            Assert.Equal("SamlSession", expired.Name.Value);
            Assert.Equal(string.Empty, expired.Value.Value);
            Assert.True(expired.Expires <= DateTimeOffset.UtcNow);
        }

        [Theory]
        [InlineData(true, Saml2StatusCodes.Success, "Authenticated user")]
        [InlineData(false, Saml2StatusCodes.Responder, "Responder")]
        [InlineData(false, Saml2StatusCodes.Success, "Claims Identity")]
        public async Task SessionGuardsRejectInvalidStateBeforeIssuingCookie(bool signedIn, Saml2StatusCodes status, string reason)
        {
            var context = new DefaultHttpContext { User = new ClaimsPrincipal(new ClaimsIdentity(signedIn ? "cookie" : null)) };
            var response = new Saml2AuthnResponse(new Saml2Configuration())
            {
                Status = status,
                ClaimsIdentity = new ClaimsIdentity()
            };
            var error = await Assert.ThrowsAsync<InvalidOperationException>(() => response.CreateSession(context));
            Assert.Contains(reason, error.Message);
            Assert.False(context.Response.Headers.ContainsKey("Set-Cookie"));
        }
    }
}
