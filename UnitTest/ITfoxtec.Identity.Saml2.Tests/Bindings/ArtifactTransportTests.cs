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
        [InlineData("urn:test:sp", "https://idp.example.test/sso", false)]
        [InlineData("urn:test:sp", "https://idp.example.test/sso", true)]
        [InlineData("urn:test:idp", "https://sp.example.test/acs", false)]
        [InlineData("urn:test:idp", "https://sp.example.test/acs", true)]
        public void ArtifactRedirectUsesExpectedWireParameters(string issuer, string destination, bool includeRelayState)
        {
            var config = Configuration();
            config.Issuer = issuer;
            config.AllowedIssuer = issuer;
            var resolve = new Saml2ArtifactResolve(config) { Destination = new Uri(destination) };
            var relayState = includeRelayState ? "session A&B +/=" : null;
            var outgoing = new Saml2ArtifactBinding { RelayState = relayState }.Bind(resolve);
            var rawParameters = outgoing.RedirectLocation.Query.Substring(1).Split('&');
            var decoded = HttpUtility.ParseQueryString(outgoing.RedirectLocation.Query);

            Assert.StartsWith(destination + "?", outgoing.RedirectLocation.OriginalString);
            Assert.Equal(includeRelayState ? new[] { "RelayState", "SAMLart" } : new[] { "SAMLart" },
                rawParameters.Select(parameter => parameter.Split('=')[0]).OrderBy(name => name));
            Assert.Contains("SAMLart=" + Uri.EscapeDataString(resolve.Artifact), rawParameters);
            Assert.Equal(resolve.Artifact, decoded["SAMLart"]);
            Assert.Equal(relayState, decoded["RelayState"]);
            using var sha1 = SHA1.Create();
            Assert.Equal(sha1.ComputeHash(Encoding.UTF8.GetBytes(issuer)),
                Convert.FromBase64String(decoded["SAMLart"]!).Skip(4).Take(20));
            if (includeRelayState)
            {
                Assert.Contains("RelayState=" + Uri.EscapeDataString(relayState!), rawParameters);
            }

            var incoming = new Saml2ArtifactBinding();
            var request = new HttpRequest { Method = "GET", QueryString = outgoing.RedirectLocation.Query, Query = decoded };
            Assert.Equal(resolve.Artifact, incoming.Unbind(request, new Saml2ArtifactResolve(config)).Artifact);
            Assert.Equal(relayState, incoming.RelayState);
        }

        [Fact]
        public void ArtifactRedirectPreservesDestinationQueryParameters()
        {
            var resolve = new Saml2ArtifactResolve(Configuration())
            {
                Destination = new Uri("https://idp.example.test/sso?tenant=example")
            };
            var outgoing = new Saml2ArtifactBinding { RelayState = "state" }.Bind(resolve);
            var parameters = outgoing.RedirectLocation.Query.Substring(1).Split('&');

            Assert.Equal(new[] { "tenant", "SAMLart", "RelayState" },
                parameters.Select(parameter => parameter.Split('=')[0]));
            var decoded = HttpUtility.ParseQueryString(outgoing.RedirectLocation.Query);
            Assert.Equal("example", decoded["tenant"]);
            Assert.Equal(resolve.Artifact, decoded["SAMLart"]);
            Assert.Equal("state", decoded["RelayState"]);
        }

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

            var http = method == "GET" ? new HttpRequest { Method = method, QueryString = outgoing.RedirectLocation.Query, Query = query } : new HttpRequest { Method = method, Form = query };
            var incoming = new Saml2ArtifactBinding();
            var received = incoming.Unbind(http, new Saml2ArtifactResolve(Configuration()));
            Assert.Equal(resolve.Artifact, received.Artifact);
            Assert.Equal(outgoing.RelayState, incoming.RelayState);
        }

        [Theory]
        [InlineData("SAMLart", "SAMLart")]
        [InlineData("RelayState", "RelayState")]
        [InlineData("SAMLRequest", "SAMLResponse")]
        public void ArtifactPostRejectsAmbiguousFormFields(string first, string second)
        {
            var config = Configuration();
            var outgoing = new Saml2ArtifactBinding { RelayState = "state" }.Bind(new Saml2ArtifactResolve(config));
            var form = HttpUtility.ParseQueryString(outgoing.RedirectLocation.Query);
            if (form[first] == null)
            {
                form.Add(first, "one");
            }
            form.Add(second, form[first]);

            var request = new HttpRequest { Method = "POST", Form = form };
            var binding = new Saml2ArtifactBinding();
            Assert.Multiple(
                () => Assert.Throws<InvalidDataException>(() => binding.IsRequest(request)),
                () => Assert.Throws<InvalidDataException>(() => binding.IsResponse(request)),
                () => Assert.Throws<InvalidDataException>(() => binding.ReadSamlResponse(request, new Saml2ArtifactResolve(config))),
                () => Assert.Throws<InvalidDataException>(() => binding.Unbind(request, new Saml2ArtifactResolve(config))));
        }

        [Fact]
        public void ArtifactPostAllowsRepeatedUnrelatedFieldsAndLiteralComma()
        {
            var config = Configuration();
            var resolve = new Saml2ArtifactResolve(config);
            var outgoing = new Saml2ArtifactBinding { RelayState = "one,two" }.Bind(resolve);
            var form = HttpUtility.ParseQueryString(outgoing.RedirectLocation.Query);
            form.Add("option", "one");
            form.Add("option", "two");

            var request = new HttpRequest { Method = "POST", Form = form };
            var binding = new Saml2ArtifactBinding();
            Assert.Equal(resolve.Artifact, binding.Unbind(request, new Saml2ArtifactResolve(config)).Artifact);
            Assert.Equal(outgoing.RelayState, binding.RelayState);
        }

        [Theory]
        [InlineData("relaystate", "RelayState", "two")]
        [InlineData("RelayState", "relaystate", "one")]
        [InlineData("relaystate", "RELAYSTATE", null)]
        public void DirectPostReadsOnlyExactNamesWhenFormKeepsSeparateKeys(string first, string second, string? expectedState)
        {
            var form = new System.Collections.Specialized.NameValueCollection(StringComparer.Ordinal)
            {
                { "SAMLart", "artifact" },
                { first, "one" },
                { second, "two" }
            };
            var request = new HttpRequest { Method = "POST", Form = form };
            var binding = new Saml2ArtifactBinding();
            binding.ReadSamlResponse(request, new Saml2ArtifactResolve(Configuration()));
            Assert.Equal(expectedState, binding.RelayState);
        }

        [Fact]
        public void PostBindingsIgnoreSingleFieldsWithIncorrectCase()
        {
            var request = new HttpRequest { Method = "POST", Form = HttpUtility.ParseQueryString("samlrequest=one&samlart=two&relaystate=three") };
            var postBinding = new Saml2PostBinding();
            Assert.False(postBinding.IsRequest(request));
            Assert.Throws<Saml2BindingException>(() => postBinding.ReadSamlRequest(request, new Saml2AuthnRequest(Configuration())));
            var binding = new Saml2ArtifactBinding();
            Assert.False(binding.IsResponse(request));

            request.Form.Remove("samlart");
            request.Form.Add("SAMLart", "artifact");
            var received = new Saml2ArtifactResolve(Configuration());
            binding.ReadSamlResponse(request, received);
            Assert.Equal("artifact", received.Artifact);
            Assert.Null(binding.RelayState);
        }

        [Theory]
        [InlineData("GET")]
        [InlineData("POST")]
        public void ArtifactAndRelayStateComeFromTheSelectedTransport(string method)
        {
            var queryResolve = new Saml2ArtifactResolve(Configuration());
            var queryOutgoing = new Saml2ArtifactBinding { RelayState = "query-state" }.Bind(queryResolve);
            var formResolve = new Saml2ArtifactResolve(Configuration());
            var formOutgoing = new Saml2ArtifactBinding { RelayState = "form-state" }.Bind(formResolve);
            Assert.NotEqual(queryResolve.Artifact, formResolve.Artifact);

            var request = new HttpRequest
            {
                Method = method,
                Query = HttpUtility.ParseQueryString(queryOutgoing.RedirectLocation.Query),
                Form = HttpUtility.ParseQueryString(formOutgoing.RedirectLocation.Query)
            };
            if (method == "GET")
            {
                request.QueryString = queryOutgoing.RedirectLocation.Query;
            }
            var incoming = new Saml2ArtifactBinding();
            var received = incoming.Unbind(request, new Saml2ArtifactResolve(Configuration()));

            Assert.Equal(method == "GET" ? queryResolve.Artifact : formResolve.Artifact, received.Artifact);
            Assert.Equal(method == "GET" ? "query-state" : "form-state", incoming.RelayState);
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
            var http = new HttpRequest { Method = "GET", QueryString = outgoing.RedirectLocation.Query, Query = HttpUtility.ParseQueryString(outgoing.RedirectLocation.Query) };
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
