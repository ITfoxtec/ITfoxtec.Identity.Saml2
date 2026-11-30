using ITfoxtec.Identity.Saml2.Http;
using System.Security.Cryptography;
using System.Text;
using HttpUtility = System.Web.HttpUtility;

namespace ITfoxtec.Identity.Saml2.Tests.Bindings
{
    public class ArtifactTransportTests
    {
        private const string Issuer = "urn:test:sp";
        private const int Index = 513;

        [Theory]
        [InlineData("GET")]
        [InlineData("POST")]
        public void TypeFourArtifactPreservesSourceEndpointAndRelayState(string method)
        {
            var sender = Configuration();
            var resolve = new Saml2ArtifactResolve(sender);
            var outgoing = new Saml2ArtifactBinding { RelayState = "session A&B" }.Bind(resolve);
            var query = HttpUtility.ParseQueryString(outgoing.RedirectLocation.Query);
            var bytes = Convert.FromBase64String(query["SAMLart"]!);
            Assert.Equal(44, bytes.Length);
            Assert.Equal(new byte[] { 0, 4, 2, 1 }, bytes.Take(4));
            using var sha1 = SHA1.Create();
            Assert.Equal(sha1.ComputeHash(Encoding.UTF8.GetBytes(Issuer)), bytes.Skip(4).Take(20));
            var second = new Saml2ArtifactResolve(sender);
            new Saml2ArtifactBinding().Bind(second);
            Assert.NotEqual(resolve.Artifact, second.Artifact);

            var http = method == "GET" ? new HttpRequest { Method = method, Query = query } : new HttpRequest { Method = method, Form = query };
            var incoming = new Saml2ArtifactBinding();
            var received = incoming.Unbind(http, new Saml2ArtifactResolve(Configuration()));
            Assert.Equal(resolve.Artifact, received.Artifact);
            Assert.Equal(outgoing.RelayState, incoming.RelayState);
        }

        [Theory]
        [InlineData("urn:test:other", Index, "Issuer")]
        [InlineData(Issuer, 1, "Index")]
        public void ArtifactMustMatchConfiguredPartnerAndResolutionService(string allowedIssuer, int index, string reason)
        {
            var outgoing = new Saml2ArtifactBinding().Bind(new Saml2ArtifactResolve(Configuration()));
            var config = Configuration();
            config.AllowedIssuer = allowedIssuer;
            config.ArtifactResolutionService.Index = index;
            var http = new HttpRequest { Method = "GET", Query = HttpUtility.ParseQueryString(outgoing.RedirectLocation.Query) };
            var error = Assert.Throws<Saml2RequestException>(() => new Saml2ArtifactBinding().Unbind(http, new Saml2ArtifactResolve(config)));
            Assert.Contains(reason, error.Message);
        }

        private static Saml2Configuration Configuration()
        {
            return new Saml2Configuration
            {
                Issuer = Issuer,
                AllowedIssuer = Issuer,
                SingleSignOnDestination = new Uri("https://idp.example.test/sso"),
                ArtifactResolutionService = new Saml2IndexedEndpoint { Index = Index, Location = new Uri("https://sp.example.test/resolve") }
            };
        }
    }
}
