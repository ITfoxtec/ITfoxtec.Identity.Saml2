using ITfoxtec.Identity.Saml2.Http;
using ITfoxtec.Identity.Saml2.Schemas;
using ITfoxtec.Identity.Saml2.Schemas.Conditions;
using ITfoxtec.Identity.Saml2.Tests.Cryptography;
using System.Collections.Specialized;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.ServiceModel.Security;
using System.Text;
using System.Xml.Linq;

namespace ITfoxtec.Identity.Saml2.Tests.Bindings
{
    public class Saml2AuthnRequestParsingTests
    {
        [Fact]
        public void ReadSamlRequest_ReadsOnlyDirectChildrenIncludingLegacyRequesterIdsInOrder()
        {
            var xml = """
                <p:AuthnRequest xmlns:p="urn:oasis:names:tc:SAML:2.0:protocol"
                    xmlns:a="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:e="urn:test:extension"
                    ID="_request" Version="2.0" IssueInstant="2026-01-01T00:00:00Z">
                  <p:Extensions><e:Extra><a:AuthnContextClassRef>outside</a:AuthnContextClassRef><p:RequesterID>outside</p:RequesterID></e:Extra></p:Extensions>
                  <p:RequestedAuthnContext>
                    <a:AuthnContextClassRef> urn:test:first </a:AuthnContextClassRef>
                    <AuthnContextClassRef>unqualified</AuthnContextClassRef>
                    <e:Extra><a:AuthnContextClassRef>nested</a:AuthnContextClassRef></e:Extra>
                    <e:AuthnContextClassRef>foreign</e:AuthnContextClassRef>
                    <a:AuthnContextClassRef>urn:test:second</a:AuthnContextClassRef>
                  </p:RequestedAuthnContext>
                  <p:Scoping>
                    <p:RequesterID>urn:test:one</p:RequesterID>
                    <RequesterID> urn:test:legacy </RequesterID>
                    <e:RequesterID>foreign</e:RequesterID>
                    <e:Extra><RequesterID>nested</RequesterID><p:RequesterID>nested</p:RequesterID></e:Extra>
                    <p:RequesterID>urn:test:three</p:RequesterID>
                  </p:Scoping>
                </p:AuthnRequest>
                """;

            var request = ReadRequest(xml);

            Assert.Equal(new[] { "urn:test:first", "urn:test:second" }, request.RequestedAuthnContext.AuthnContextClassRef);
            Assert.Equal(new[] { "urn:test:one", "urn:test:legacy", "urn:test:three" }, request.Scoping.RequesterID);
        }

        [Fact]
        public void Unbind_IgnoresValuesInjectedInsideAValidRequestSignature()
        {
            using var key = RSA.Create(2048);
            using var certificate = new CertificateRequest("CN=request-test", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
                .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
            var config = new Saml2Configuration
            {
                Issuer = "https://sp.example.test",
                SingleSignOnDestination = new Uri("https://idp.example.test/sso"),
                SigningCertificate = certificate,
                SignAuthnRequest = true,
                CertificateValidationMode = X509CertificateValidationMode.None,
                RevocationMode = X509RevocationMode.NoCheck
            };
            config.SignatureValidationCertificates.Add(certificate);
            var request = new Saml2AuthnRequest(config)
            {
                RequestedAuthnContext = new RequestedAuthnContext { AuthnContextClassRef = new[] { "urn:test:expected-context" } },
                Scoping = new Scoping { RequesterID = new[] { "urn:test:expected-requester" } }
            };
            var document = new Saml2PostBinding().Bind(request).XmlDocument;
            var signature = document.DocumentElement!["Signature", SignedXml.XmlDsigNamespaceUrl]!;
            var injected = document.CreateElement("ds", "Object", SignedXml.XmlDsigNamespaceUrl);
            var context = document.CreateElement("a", "AuthnContextClassRef", Saml2Constants.AssertionNamespaceX.NamespaceName);
            context.InnerText = "urn:test:injected-context";
            var requester = document.CreateElement("p", "RequesterID", Saml2Constants.ProtocolNamespaceX.NamespaceName);
            requester.InnerText = "urn:test:injected-requester";
            injected.AppendChild(context);
            injected.AppendChild(requester);
            signature.AppendChild(injected);

            var received = new Saml2AuthnRequest(config);
            new Saml2PostBinding().Unbind(CreateHttpRequest(document.OuterXml), received);

            Assert.Equal(new[] { "urn:test:expected-context" }, received.RequestedAuthnContext.AuthnContextClassRef);
            Assert.Equal(new[] { "urn:test:expected-requester" }, received.Scoping.RequesterID);
        }

        [Fact]
        public void ToXml_WritesProtocolQualifiedRequesterIdsThatRoundTrip()
        {
            var request = new Saml2AuthnRequest(new Saml2Configuration())
            {
                Scoping = new Scoping { RequesterID = new[] { "urn:test:one", "urn:test:two" } }
            };
            var xml = request.ToXml().OuterXml;
            var protocol = Saml2Constants.ProtocolNamespaceX;
            var scoping = XElement.Parse(xml).Element(protocol + "Scoping")!;
            Assert.All(scoping.Elements(), e => Assert.Equal(protocol + "RequesterID", e.Name));
            Assert.Equal(request.Scoping.RequesterID, ReadRequest(xml).Scoping.RequesterID);
        }

        [Fact]
        public void LoginRequestPublishesSubjectNamePolicyAndIdpSelection()
        {
            var request = new Saml2AuthnRequest(new Saml2Configuration { Issuer = "urn:test:sp" })
            {
                AssertionConsumerServiceUrl = new Uri("https://sp.example.test/acs"),
                ProtocolBinding = ProtocolBindings.HttpPost,
                AttributeConsumingServiceIndex = 7,
                ProviderName = "Partner",
                ForceAuthn = true,
                Subject = new Subject { NameID = new NameID { ID = "subject", Format = NameIdentifierFormats.Persistent.OriginalString } },
                NameIdPolicy = new NameIdPolicy { AllowCreate = false, Format = NameIdentifierFormats.Persistent.OriginalString, SPNameQualifier = "urn:test:sp" },
                RequestedAuthnContext = new RequestedAuthnContext { Comparison = AuthnContextComparisonTypes.Exact, AuthnContextClassRef = new[] { "urn:test:mfa" } },
                Scoping = new Scoping
                {
                    IDPList = new IDPList { IDPEntry = new[] { new IDPEntry { ProviderID = "urn:test:idp", Name = "Partner IdP", Loc = "https://idp.example.test/sso" } } }
                }
            };
            var xml = request.ToXml().OuterXml;
            var root = XElement.Parse(xml);
            var protocol = Saml2Constants.ProtocolNamespaceX;
            var assertion = Saml2Constants.AssertionNamespaceX;
            var read = ReadRequest(xml);
            Assert.True(read.ForceAuthn);
            Assert.Equal(request.AssertionConsumerServiceUrl, read.AssertionConsumerServiceUrl);
            Assert.Equal(ProtocolBindings.HttpPost, read.ProtocolBinding);
            Assert.Equal(7, read.AttributeConsumingServiceIndex);
            Assert.Equal("Partner", read.ProviderName);
            Assert.Equal("subject", read.Subject.NameID.ID);
            Assert.Equal(NameIdentifierFormats.Persistent.OriginalString, (string?)root.Element(assertion + "Subject")!.Element(assertion + "NameID")!.Attribute("Format"));
            Assert.False(read.NameIdPolicy.AllowCreate);
            Assert.Equal("urn:test:sp", read.NameIdPolicy.SPNameQualifier);
            Assert.Equal(AuthnContextComparisonTypes.Exact, read.RequestedAuthnContext.Comparison);
            Assert.Equal("urn:test:mfa", Assert.Single(read.RequestedAuthnContext.AuthnContextClassRef));
            var entry = root.Element(protocol + "Scoping")!.Element(protocol + "IDPList")!.Element(protocol + "IDPEntry")!;
            Assert.Equal("urn:test:idp", (string?)entry.Attribute("ProviderID"));
            Assert.Equal("Partner IdP", (string?)entry.Attribute("Name"));
            Assert.Equal("https://idp.example.test/sso", (string?)entry.Attribute("Loc"));
        }

        [Fact]
        public void LoginRequestWritesUtcValidityAudienceAndProxyRestrictions()
        {
            var start = new DateTimeOffset(2026, 1, 1, 9, 0, 0, TimeSpan.FromHours(1));
            var request = new Saml2AuthnRequest(new Saml2Configuration())
            {
                Conditions = new Condition
                {
                    NotBefore = start,
                    NotOnOrAfter = start.AddMinutes(5),
                    Items = new ICondition[]
                    {
                        new AudienceRestriction { Audiences = new List<Audience> { new Audience { Uri = "urn:test:sp" } } },
                        new OneTimeUse(),
                        new ProxyRestriction { Count = 1, Audiences = new List<Audience> { new Audience { Uri = "urn:test:proxy" } } }
                    }
                }
            };
            var ns = Saml2Constants.AssertionNamespaceX;
            var conditions = XElement.Parse(request.ToXml().OuterXml).Element(ns + "Conditions")!;
            Assert.Equal(start.ToUniversalTime(), (DateTimeOffset)conditions.Attribute("NotBefore")!);
            Assert.Equal(start.AddMinutes(5).ToUniversalTime(), (DateTimeOffset)conditions.Attribute("NotOnOrAfter")!);
            Assert.Equal("urn:test:sp", conditions.Element(ns + "AudienceRestriction")!.Element(ns + "Audience")!.Value);
            Assert.NotNull(conditions.Element(ns + "OneTimeUse"));
            var proxy = conditions.Element(ns + "ProxyRestriction")!;
            Assert.Equal(1, (int)proxy.Attribute("Count")!);
            Assert.Equal("urn:test:proxy", proxy.Element(ns + "Audience")!.Value);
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
            var query = new Saml2RedirectBinding().Bind(login).RedirectLocation.Query;
            var http = new HttpRequest { Method = "GET", QueryString = query, Query = System.Web.HttpUtility.ParseQueryString(query) };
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

        private static Saml2AuthnRequest ReadRequest(string xml)
        {
            return (Saml2AuthnRequest)new Saml2PostBinding().ReadSamlRequest(CreateHttpRequest(xml), new Saml2AuthnRequest(new Saml2Configuration()));
        }

        private static HttpRequest CreateHttpRequest(string xml)
        {
            return new HttpRequest
            {
                Method = "POST",
                Form = new NameValueCollection { ["SAMLRequest"] = Convert.ToBase64String(Encoding.UTF8.GetBytes(xml)) }
            };
        }
    }
}
