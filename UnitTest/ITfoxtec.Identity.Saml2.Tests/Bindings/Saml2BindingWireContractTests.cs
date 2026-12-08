using ITfoxtec.Identity.Saml2.Claims;
using ITfoxtec.Identity.Saml2.Http;
using ITfoxtec.Identity.Saml2.Schemas;
using ITfoxtec.Identity.Saml2.Tests.Cryptography;
using System.Collections.Specialized;
using System.IO.Compression;
using System.Net;
using System.Security.Claims;
using System.Security.Cryptography.X509Certificates;
using System.ServiceModel.Security;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using HttpUtility = System.Web.HttpUtility;
#if NETFRAMEWORK
using Saml2NameIdentifier = System.IdentityModel.Tokens.Saml2NameIdentifier;
#else
using Saml2NameIdentifier = Microsoft.IdentityModel.Tokens.Saml2.Saml2NameIdentifier;
#endif

namespace ITfoxtec.Identity.Saml2.Tests.Bindings
{
    public class Saml2BindingWireContractTests
    {
        private const string SpIssuer = "urn:test:sp";
        private const string IdpIssuer = "urn:test:idp";
        private const string Subject = "person@example.test";
        private const string RelayState = "return=/start?a=1&b=2 <ready> \"yes\"";
        private static readonly XNamespace Protocol = Saml2Constants.ProtocolNamespaceX;
        private static readonly XNamespace Assertion = Saml2Constants.AssertionNamespaceX;

        [Theory]
        [InlineData("AuthnRequest", false)]
        [InlineData("AuthnRequest", true)]
        [InlineData("AuthnResponse", false)]
        [InlineData("AuthnResponse", true)]
        [InlineData("LogoutRequest", false)]
        [InlineData("LogoutRequest", true)]
        [InlineData("LogoutResponse", false)]
        [InlineData("LogoutResponse", true)]
        public void RedirectPreservesSamlParameterNamesAndMessageValues(string kind, bool includeRelayState)
        {
            using var certificate = TestCertificates.CreateRsa();
            var message = CreateMessage(kind, certificate);
            var name = ParameterName(kind);
            var binding = new Saml2RedirectBinding { RelayState = includeRelayState ? RelayState : null };
            BindRedirect(binding, message);

            Assert.Equal(message.Destination.GetLeftPart(UriPartial.Path), binding.RedirectLocation.GetLeftPart(UriPartial.Path));
            var rawParameters = binding.RedirectLocation.Query.TrimStart('?').Split('&');
            var expectedNames = includeRelayState
                ? new[] { name, "RelayState", "SigAlg", "Signature" }
                : new[] { name, "SigAlg", "Signature" };
            Assert.Equal(expectedNames, rawParameters.Select(p => p.Substring(0, p.IndexOf('='))));
            var query = HttpUtility.ParseQueryString(binding.RedirectLocation.Query);
            Assert.Equal(includeRelayState ? RelayState : null, query["RelayState"]);
            Assert.Equal(message.Config.SignatureAlgorithm, query["SigAlg"]);
            Assert.NotEmpty(Convert.FromBase64String(query["Signature"]!));

            using var compressed = new MemoryStream(Convert.FromBase64String(query[name]!));
            using var inflater = new DeflateStream(compressed, CompressionMode.Decompress);
            var xml = XDocument.Load(inflater);
            AssertWireMessage(xml, message, kind);

            var request = new HttpRequest { Method = "GET", QueryString = binding.RedirectLocation.Query, Query = query };
            var incoming = new Saml2RedirectBinding();
            var received = Unbind(incoming, request, kind, Receiver(kind, certificate));
            AssertReceivedMessage(received, message, kind);
            Assert.Equal(includeRelayState ? RelayState : null, incoming.RelayState);
        }

        [Theory]
        [InlineData("AuthnRequest", false)]
        [InlineData("AuthnRequest", true)]
        [InlineData("AuthnResponse", false)]
        [InlineData("AuthnResponse", true)]
        [InlineData("LogoutRequest", false)]
        [InlineData("LogoutRequest", true)]
        [InlineData("LogoutResponse", false)]
        [InlineData("LogoutResponse", true)]
        public void PostPreservesSamlFormFieldNamesAndMessageValues(string kind, bool includeRelayState)
        {
            using var certificate = TestCertificates.CreateRsa();
            var message = CreateMessage(kind, certificate);
            var name = ParameterName(kind);
            var binding = new Saml2PostBinding { RelayState = includeRelayState ? RelayState : null };
            BindPost(binding, message);

            var form = Assert.Single(Regex.Matches(binding.PostContent,
                @"<form\b(?<attributes>[^>]*)>(?<body>.*?)</form>", RegexOptions.IgnoreCase | RegexOptions.Singleline).Cast<Match>());
            var formTag = "<form" + form.Groups["attributes"].Value + ">";
            Assert.Equal("post", HtmlAttribute(formTag, "method"));
            Assert.Equal(message.Destination.OriginalString, HtmlAttribute(formTag, "action"));
            var inputs = Regex.Matches(form.Groups["body"].Value, @"<input\b[^>]*>", RegexOptions.IgnoreCase)
                .Cast<Match>().Where(input => HtmlAttribute(input.Value, "type") == "hidden").ToArray();
            Assert.Equal(includeRelayState ? new[] { name, "RelayState" } : new[] { name },
                inputs.Select(input => HtmlAttribute(input.Value, "name")));
            var fields = new NameValueCollection();
            foreach (var input in inputs)
            {
                fields.Add(HtmlAttribute(input.Value, "name"), HtmlAttribute(input.Value, "value"));
            }
            Assert.Equal(includeRelayState ? RelayState : null, fields["RelayState"]);
            var xml = XDocument.Parse(Encoding.UTF8.GetString(Convert.FromBase64String(fields[name]!)));
            AssertWireMessage(xml, message, kind);

            var request = new HttpRequest { Method = "POST", Form = fields };
            var incoming = new Saml2PostBinding();
            var received = Unbind(incoming, request, kind, Receiver(kind, certificate));
            AssertReceivedMessage(received, message, kind);
            Assert.Equal(includeRelayState ? RelayState : null, incoming.RelayState);
        }

        [Theory]
        [InlineData("AuthnRequest", "SAMLRequest")]
        [InlineData("AuthnRequest", "SAMLResponse")]
        [InlineData("AuthnRequest", "RelayState")]
        [InlineData("LogoutResponse", "SAMLResponse")]
        [InlineData("LogoutResponse", "SAMLRequest")]
        [InlineData("LogoutResponse", "SAMLart")]
        [InlineData("LogoutResponse", "SigAlg")]
        [InlineData("LogoutResponse", "Signature")]
        public void PostBindingRejectsAmbiguousFormFields(string kind, string addedField)
        {
            using var certificate = TestCertificates.CreateRsa();
            var message = CreateMessage(kind, certificate);
            var outgoing = new Saml2PostBinding();
            BindPost(outgoing, message);
            var name = ParameterName(kind);
            var form = new NameValueCollection { [name] = Convert.ToBase64String(Encoding.UTF8.GetBytes(outgoing.XmlDocument.OuterXml)) };
            if (addedField != "SAMLRequest" && addedField != "SAMLResponse")
            {
                form.Add(addedField, "one");
            }
            form.Add(addedField, "two");

            var request = new HttpRequest { Method = "POST", Form = form };
            var binding = new Saml2PostBinding();
            var config = Receiver(kind, certificate);
            Assert.Multiple(
                () => Assert.Throws<InvalidDataException>(() => binding.IsRequest(request)),
                () => Assert.Throws<InvalidDataException>(() => binding.IsResponse(request)),
                () => Assert.Throws<InvalidDataException>(() => name == "SAMLRequest"
                    ? binding.ReadSamlRequest(request, new Saml2AuthnRequest(config))
                    : binding.ReadSamlResponse(request, new Saml2LogoutResponse(config))),
                () => Assert.Throws<InvalidDataException>(() => Unbind(binding, request, kind, config)));
        }

        [Fact]
        public void PostPreservesDestinationQueryParametersInFormAction()
        {
            using var certificate = TestCertificates.CreateRsa();
            var message = CreateMessage("AuthnRequest", certificate);
            message.Destination = new Uri("https://idp.example.test/saml?tenant=example");
            var binding = new Saml2PostBinding().Bind(message);
            var form = Assert.Single(Regex.Matches(binding.PostContent, @"<form\b[^>]*>", RegexOptions.IgnoreCase).Cast<Match>());

            Assert.Equal(message.Destination.OriginalString, HtmlAttribute(form.Value, "action"));
        }

        [Theory]
        [InlineData("GET", "SAMLRequest")]
        [InlineData("GET", "SAMLResponse")]
        [InlineData("POST", "SAMLRequest")]
        [InlineData("POST", "SAMLResponse")]
        public void BindingRejectsTheWrongHttpMethod(string method, string messageName)
        {
            using var certificate = TestCertificates.CreateRsa();
            var kind = messageName == "SAMLRequest" ? "AuthnRequest" : "LogoutResponse";
            var request = new HttpRequest
            {
                Method = method,
                Query = new NameValueCollection { [messageName] = "ignored" },
                Form = new NameValueCollection { [messageName] = "ignored" }
            };
            var incoming = Receiver(kind, certificate);
            if (method == "GET")
            {
                Assert.Throws<InvalidSaml2BindingException>(() => Unbind(new Saml2PostBinding(), request, kind, incoming));
            }
            else
            {
                Assert.Throws<InvalidSaml2BindingException>(() => Unbind(new Saml2RedirectBinding(), request, kind, incoming));
            }
        }

        [Theory]
        [InlineData("GET", "AuthnRequest")]
        [InlineData("GET", "LogoutResponse")]
        [InlineData("POST", "AuthnRequest")]
        [InlineData("POST", "LogoutResponse")]
        public void BindingRequiresTheExpectedSamlMessageField(string method, string kind)
        {
            using var certificate = TestCertificates.CreateRsa();
            var otherName = ParameterName(kind) == "SAMLRequest" ? "SAMLResponse" : "SAMLRequest";
            var fields = new NameValueCollection { [otherName] = "ignored" };
            var request = new HttpRequest { Method = method, Query = fields, Form = fields };
            var binding = method == "GET" ? (Saml2Binding)new Saml2RedirectBinding() : new Saml2PostBinding();

            var error = Assert.Throws<Saml2BindingException>(() => Unbind(binding, request, kind, Receiver(kind, certificate)));
            Assert.Contains(ParameterName(kind), error.Message);
        }

        private static Saml2Request CreateMessage(string kind, X509Certificate2 certificate)
        {
            var response = kind.EndsWith("Response", StringComparison.Ordinal);
            var destination = new Uri(response ? "https://sp.example.test/saml" : "https://idp.example.test/saml");
            var config = new Saml2Configuration
            {
                Issuer = response ? IdpIssuer : SpIssuer,
                SigningCertificate = certificate,
                SignAuthnRequest = true,
                SingleSignOnDestination = destination,
                SingleLogoutDestination = destination
            };
            switch (kind)
            {
                case "AuthnRequest":
                    return new Saml2AuthnRequest(config) { ForceAuthn = true };
                case "AuthnResponse":
                    var authn = new Saml2AuthnResponse(config)
                    {
                        Status = Saml2StatusCodes.Success,
                        ClaimsIdentity = new ClaimsIdentity(new[]
                        {
                            new Claim(ClaimTypes.NameIdentifier, Subject),
                            new Claim(ClaimTypes.Email, Subject)
                        })
                    };
                    authn.CreateSecurityToken(SpIssuer);
                    return authn;
                case "LogoutRequest":
                    return new Saml2LogoutRequest(config) { NameId = new Saml2NameIdentifier(Subject), SessionIndex = "session-1" };
                case "LogoutResponse":
                    return new Saml2LogoutResponse(config) { Status = Saml2StatusCodes.Success, InResponseToAsString = "_request" };
                default:
                    throw new ArgumentOutOfRangeException(nameof(kind));
            }
        }

        private static Saml2Configuration Receiver(string kind, X509Certificate2 certificate)
        {
            var response = kind.EndsWith("Response", StringComparison.Ordinal);
            var config = new Saml2Configuration
            {
                Issuer = response ? SpIssuer : IdpIssuer,
                AllowedIssuer = response ? IdpIssuer : SpIssuer,
                SignAuthnRequest = true,
                CertificateValidationMode = X509CertificateValidationMode.None,
                RevocationMode = X509RevocationMode.NoCheck
            };
            config.SignatureValidationCertificates.Add(certificate);
            config.AllowedAudienceUris.Add(SpIssuer);
            return config;
        }

        private static string ParameterName(string kind) => kind.EndsWith("Response", StringComparison.Ordinal) ? "SAMLResponse" : "SAMLRequest";

        private static string HtmlAttribute(string tag, string name)
        {
            var match = Regex.Match(tag, @"(?:^|\s)" + Regex.Escape(name) + @"\s*=\s*""(?<value>[^""]*)""", RegexOptions.IgnoreCase);
            Assert.True(match.Success, $"Missing {name} in {tag}");
            return WebUtility.HtmlDecode(match.Groups["value"].Value);
        }

        private static void BindRedirect(Saml2RedirectBinding binding, Saml2Request message)
        {
            if (message is Saml2Response response) binding.Bind(response);
            else binding.Bind(message);
        }

        private static void BindPost(Saml2PostBinding binding, Saml2Request message)
        {
            if (message is Saml2Response response) binding.Bind(response);
            else binding.Bind(message);
        }

        private static Saml2Request Unbind(Saml2Binding binding, HttpRequest request, string kind, Saml2Configuration config)
        {
            switch (kind)
            {
                case "AuthnRequest": return binding.Unbind(request, new Saml2AuthnRequest(config));
                case "AuthnResponse": return binding.Unbind(request, new Saml2AuthnResponse(config));
                case "LogoutRequest": return binding.Unbind(request, new Saml2LogoutRequest(config));
                case "LogoutResponse": return binding.Unbind(request, new Saml2LogoutResponse(config));
                default: throw new ArgumentOutOfRangeException(nameof(kind));
            }
        }

        private static void AssertWireMessage(XDocument xml, Saml2Request message, string kind)
        {
            var root = Assert.IsType<XElement>(xml.Root);
            Assert.Equal(Protocol + (kind == "AuthnResponse" ? "Response" : kind), root.Name);
            Assert.Equal(message.IdAsString, root.Attribute("ID")?.Value);
            Assert.Equal(message.Destination.OriginalString, root.Attribute("Destination")?.Value);
            Assert.Equal(message.Issuer, root.Element(Assertion + "Issuer")?.Value);
            switch (kind)
            {
                case "AuthnRequest": Assert.Equal("true", root.Attribute("ForceAuthn")?.Value); break;
                case "AuthnResponse":
                    Assert.Equal(Subject, root.Descendants(Assertion + "NameID").Single().Value);
                    break;
                case "LogoutRequest":
                    Assert.Equal(Subject, root.Element(Assertion + "NameID")?.Value);
                    Assert.Equal("session-1", root.Element(Protocol + "SessionIndex")?.Value);
                    break;
                case "LogoutResponse":
                    Assert.Equal("_request", root.Attribute("InResponseTo")?.Value);
                    Assert.Equal("urn:oasis:names:tc:SAML:2.0:status:Success",
                        root.Element(Protocol + "Status")?.Element(Protocol + "StatusCode")?.Attribute("Value")?.Value);
                    break;
            }
        }

        private static void AssertReceivedMessage(Saml2Request received, Saml2Request sent, string kind)
        {
            Assert.Equal(sent.IdAsString, received.IdAsString);
            Assert.Equal(sent.Issuer, received.Issuer);
            switch (kind)
            {
                case "AuthnRequest": Assert.True(Assert.IsType<Saml2AuthnRequest>(received).ForceAuthn); break;
                case "AuthnResponse": Assert.Equal(Subject, Assert.IsType<Saml2AuthnResponse>(received).NameId.Value); break;
                case "LogoutRequest":
                    var logout = Assert.IsType<Saml2LogoutRequest>(received);
                    Assert.Equal(Subject, logout.NameId.Value);
                    Assert.Equal("session-1", logout.SessionIndex);
                    break;
                case "LogoutResponse":
                    var reply = Assert.IsType<Saml2LogoutResponse>(received);
                    Assert.Equal("_request", reply.InResponseToAsString);
                    Assert.Equal(Saml2StatusCodes.Success, reply.Status);
                    break;
            }
        }
    }
}
