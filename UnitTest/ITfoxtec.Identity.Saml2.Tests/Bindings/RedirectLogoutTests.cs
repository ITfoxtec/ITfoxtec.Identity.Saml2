using ITfoxtec.Identity.Saml2.Claims;
using ITfoxtec.Identity.Saml2.Cryptography;
using ITfoxtec.Identity.Saml2.Http;
using ITfoxtec.Identity.Saml2.Schemas;
using ITfoxtec.Identity.Saml2.Tests.Cryptography;
using System.Security.Claims;
using System.Security.Cryptography.X509Certificates;
using System.ServiceModel.Security;
using System.Web;

namespace ITfoxtec.Identity.Saml2.Tests.Bindings
{
    public class RedirectLogoutTests
    {
        private static readonly Uri Logout = new Uri("https://idp.example.test/logout?tenant=example");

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
        public void SignedRedirectRequiresATrustedSigningKey()
        {
            using var signing = TestCertificates.CreateRsa();
            using var other = TestCertificates.CreateRsa();
            var sender = new Saml2Configuration { Issuer = "urn:test:sp", SingleLogoutDestination = Logout, SigningCertificate = signing };
            var http = Get(new Saml2RedirectBinding().Bind(new Saml2LogoutRequest(sender)).RedirectLocation);
            Assert.Throws<InvalidSignatureException>(() => new Saml2RedirectBinding().Unbind(http, new Saml2LogoutRequest(Receiver(other, sender.Issuer))));
        }

        [Fact]
        public void AuthenticatedLogoutRequiresTheSamlNameIdClaim()
        {
            var principal = new ClaimsPrincipal(new ClaimsIdentity(new[] { new Claim(ClaimTypes.Name, "display name") }, "saml"));
            var error = Assert.Throws<InvalidOperationException>(() => new Saml2LogoutRequest(new Saml2Configuration(), principal));
            Assert.Contains(Saml2ClaimTypes.NameId, error.Message);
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
    }
}
