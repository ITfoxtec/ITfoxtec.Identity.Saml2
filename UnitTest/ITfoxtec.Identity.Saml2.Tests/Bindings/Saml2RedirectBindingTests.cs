using ITfoxtec.Identity.Saml2.Claims;
using ITfoxtec.Identity.Saml2.Cryptography;
using ITfoxtec.Identity.Saml2.Http;
using ITfoxtec.Identity.Saml2.Schemas;
using ITfoxtec.Identity.Saml2.Tests.Cryptography;
using System.Security.Claims;
using System.Security.Cryptography.X509Certificates;
using System.ServiceModel.Security;
using HttpUtility = System.Web.HttpUtility;

namespace ITfoxtec.Identity.Saml2.Tests.Bindings
{
    public class Saml2RedirectBindingTests
    {
        private static readonly Uri Logout = new Uri("https://idp.example.test/logout?tenant=example&next=/finish?flow=logout");

        [Fact]
        public void SignedLogoutRoundTripIdentifiesTheSessionAndCorrelatesTheResponse()
        {
            using var certificate = TestCertificates.CreateRsa();
            using var idpCertificate = TestCertificates.CreateRsa();
            var sender = new Saml2Configuration { Issuer = "urn:test:sp", SigningCertificate = certificate, SingleLogoutDestination = Logout };
            var recipient = Receiver(certificate, sender.Issuer);
            recipient.Issuer = "urn:test:idp";
            recipient.SigningCertificate = idpCertificate;
            recipient.SingleLogoutDestination = new Uri("https://sp.example.test/logout");
            var principal = new ClaimsPrincipal(new ClaimsIdentity(new[]
            {
                new Claim(Saml2ClaimTypes.NameId, "subject"),
                new Claim(Saml2ClaimTypes.NameIdFormat, NameIdentifierFormats.Persistent.OriginalString),
                new Claim(Saml2ClaimTypes.NameQualifier, "urn:test:idp"),
                new Claim(Saml2ClaimTypes.SPNameQualifier, sender.Issuer),
                new Claim(Saml2ClaimTypes.SessionIndex, "_session")
            }, "saml"));
            var logout = new Saml2LogoutRequest(sender, principal) { Reason = new Uri("urn:oasis:names:tc:SAML:2.0:logout:user") };
            var outbound = new Saml2RedirectBinding();
            outbound.SetRelayStateQuery(new Dictionary<string, string> { ["return"] = "/start?a=1&b=2", ["lang"] = "da" });
            var http = Get(outbound.Bind(logout).RedirectLocation);
            var inbound = new Saml2RedirectBinding();
            Assert.True(inbound.IsRequest(http));
            Assert.False(inbound.IsResponse(http));
            var read = Assert.IsType<Saml2LogoutRequest>(inbound.Unbind(http, new Saml2LogoutRequest(recipient)));

            Assert.Equal("example", http.Query["tenant"]);
            Assert.Contains("&next=/finish?flow=logout&", http.QueryString);
            Assert.Equal(logout.IdAsString, read.IdAsString);
            Assert.Equal(logout.Reason.OriginalString, read.XmlDocument.DocumentElement!.GetAttribute("Reason"));
            Assert.Equal("subject", read.NameId.Value);
            Assert.Equal(NameIdentifierFormats.Persistent, read.NameId.Format);
            Assert.Equal("urn:test:idp", read.NameId.NameQualifier);
            Assert.Equal(sender.Issuer, read.NameId.SPNameQualifier);
            Assert.Equal("_session", read.SessionIndex);
            Assert.Equal("/start?a=1&b=2", inbound.GetRelayStateQuery()["return"]);

            var response = new Saml2LogoutResponse(recipient)
            {
                InResponseTo = read.Id,
                Status = Saml2StatusCodes.PartialLogout,
                StatusMessage = "One participant is still signed in."
            };
            var reply = Get(new Saml2RedirectBinding { RelayState = inbound.RelayState }.Bind(response).RedirectLocation);
            Assert.True(inbound.IsResponse(reply));
            var accepted = inbound.Unbind(reply, new Saml2LogoutResponse(Receiver(idpCertificate, recipient.Issuer)));
            Assert.Equal(recipient.Issuer, accepted.Issuer);
            Assert.Equal(recipient.SingleLogoutDestination, accepted.Destination);
            Assert.Equal(logout.IdAsString, accepted.InResponseToAsString);
            Assert.Equal(response.Status, accepted.Status);
            Assert.Equal(response.StatusMessage, accepted.StatusMessage);
            Assert.Equal(outbound.RelayState, inbound.RelayState);
        }

        [Fact]
        public void SignedRedirectCallsReadOverrideOnlyAfterSignatureValidation()
        {
            using var signing = TestCertificates.CreateRsa();
            using var other = TestCertificates.CreateRsa();
            var sender = new Saml2Configuration { Issuer = "urn:test:sp", SingleLogoutDestination = Logout, SigningCertificate = signing };
            var http = Get(new Saml2RedirectBinding { RelayState = "return-site" }.Bind(new Saml2LogoutRequest(sender)).RedirectLocation);
            var binding = new TrackingRedirectBinding();
            Assert.Throws<InvalidSignatureException>(() => binding.Unbind(http, new Saml2LogoutRequest(Receiver(other, sender.Issuer))));
            Assert.False(binding.ReadCalled);

            var received = binding.Unbind(http, new Saml2LogoutRequest(Receiver(signing, sender.Issuer)));
            Assert.True(binding.ReadCalled);
            Assert.Equal("return-site", binding.RelayStateOnRead);
            Assert.Equal(sender.Issuer, received.Issuer);
            Assert.False(string.IsNullOrEmpty(http.QueryString));
            http.QueryString = string.Empty;
            Assert.Throws<Saml2BindingException>(() => binding.ReadSamlRequest(http, received));
        }

        [Fact]
        public void AuthenticatedLogoutRequiresTheSamlNameIdClaim()
        {
            var principal = new ClaimsPrincipal(new ClaimsIdentity(new[] { new Claim(ClaimTypes.Name, "display name") }, "saml"));
            var error = Assert.Throws<InvalidOperationException>(() => new Saml2LogoutRequest(new Saml2Configuration(), principal));
            Assert.Contains(Saml2ClaimTypes.NameId, error.Message);
        }

        [Theory]
        [InlineData(true)]
        [InlineData(false)]
        public void RedirectLoginRequiresSignatureWhenRequestedByIdentityProvider(bool signRequest)
        {
            using var certificate = TestCertificates.CreateRsa();
            var sp = new Saml2Configuration
            {
                Issuer = "urn:test:sp",
                SingleSignOnDestination = new Uri("https://idp.example.test/login"),
                SigningCertificate = certificate,
                SignAuthnRequest = signRequest
            };
            var idp = new Saml2Configuration { AllowedIssuer = sp.Issuer, SignAuthnRequest = true, CertificateValidationMode = X509CertificateValidationMode.None };
            idp.SignatureValidationCertificates.Add(certificate);
            var login = new Saml2AuthnRequest(sp);
            var http = Get(new Saml2RedirectBinding().Bind(login).RedirectLocation);
            var received = new Saml2AuthnRequest(idp);
            if (signRequest)
            {
                new Saml2RedirectBinding().Unbind(http, received);
                Assert.Equal(login.IdAsString, received.IdAsString);
                Assert.Equal(sp.Issuer, received.Issuer);
            }
            else
            {
                var error = Assert.Throws<Saml2BindingException>(() => new Saml2RedirectBinding().Unbind(http, received));
                Assert.Contains("Signature", error.Message);
            }
        }

        private static Saml2Configuration Receiver(X509Certificate2 certificate, string issuer)
        {
            var config = new Saml2Configuration { AllowedIssuer = issuer, CertificateValidationMode = X509CertificateValidationMode.None };
            config.SignatureValidationCertificates.Add(certificate);
            return config;
        }

        private static HttpRequest Get(Uri location)
        {
            return new HttpRequest { Method = "GET", QueryString = location.Query, Query = HttpUtility.ParseQueryString(location.Query) };
        }

        private sealed class TrackingRedirectBinding : Saml2RedirectBinding
        {
            public bool ReadCalled { get; private set; }
            public string? RelayStateOnRead { get; private set; }

            protected override Saml2Request Read(HttpRequest request, Saml2Request saml2RequestResponse, string messageName, bool validate, bool detectReplayedTokens)
            {
                ReadCalled = true;
                RelayStateOnRead = RelayState;
                // Unbind must use its parsed query even if the override changes the HTTP request.
                request.QueryString = string.Empty;
                return base.Read(request, saml2RequestResponse, messageName, validate, detectReplayedTokens);
            }
        }
    }
}
