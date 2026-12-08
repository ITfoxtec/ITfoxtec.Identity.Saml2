using ITfoxtec.Identity.Saml2.Schemas;
using ITfoxtec.Identity.Saml2.Schemas.Metadata;
using ITfoxtec.Identity.Saml2.Tests.Cryptography;
using System.Security.Cryptography.Xml;
using System.Xml.Linq;
using System.Xml.Schema;

namespace ITfoxtec.Identity.Saml2.Tests.Metadata
{
    public class PublishedMetadataTests
    {
        private static readonly XNamespace Md = Saml2MetadataConstants.MetadataNamespaceX;
        private static readonly XNamespace Assertion = Saml2Constants.AssertionNamespaceX;
        private static readonly Uri Login = new Uri("https://partner.example.test/login");
        private static readonly Uri Logout = new Uri("https://partner.example.test/logout");
        private static readonly Uri Resolve = new Uri("https://partner.example.test/resolve");

        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public void PublishedRoleAdvertisesSigningAndEncryptionKeysAndUsableEndpoints(bool identityProvider)
        {
            using var signing = TestCertificates.CreateRsa();
            using var encryption = TestCertificates.CreateRsa();
            var config = new Saml2Configuration { Issuer = "urn:test:partner", SigningCertificate = signing };
            var entity = new EntityDescriptor(config);
            SsoDescriptorType role;
            if (identityProvider)
            {
                role = entity.IdPSsoDescriptor = new IdPSsoDescriptor
                {
                    WantAuthnRequestsSigned = true,
                    SingleSignOnServices = new[] { new SingleSignOnService { Binding = ProtocolBindings.HttpRedirect, Location = Login } }
                };
            }
            else
            {
                role = entity.SPSsoDescriptor = new SPSsoDescriptor
                {
                    WantAssertionsSigned = true,
                    AuthnRequestsSigned = true,
                    AssertionConsumerServices = new[]
                    {
                        new AssertionConsumerService { Binding = ProtocolBindings.HttpPost, Location = Login },
                        new AssertionConsumerService { Binding = ProtocolBindings.HttpArtifact, Location = Resolve, IsDefault = false }
                    }
                };
            }
            role.SigningCertificates = new[] { signing };
            role.EncryptionCertificates = new[] { encryption };
            role.SetDefaultEncryptionMethods();
            role.NameIDFormats = new[] { NameIdentifierFormats.Persistent };
            role.ArtifactResolutionServices = new[] { new ArtifactResolutionService { Binding = ProtocolBindings.ArtifactSoap, Location = Resolve, Index = 257, IsDefault = true } };
            role.SingleLogoutServices = new[] { new SingleLogoutService { Binding = ProtocolBindings.HttpRedirect, Location = Logout, ResponseLocation = new Uri(Logout, "/reply") } };

            var document = new Saml2Metadata(entity).CreateMetadata().XmlDocument;
            var signature = new SignedXml(document);
            signature.LoadXml(document.DocumentElement!["Signature", SignedXml.XmlDsigNamespaceUrl]!);
            Assert.True(signature.CheckSignature(signing, true));
            var methods = XElement.Parse(document.OuterXml).Descendants(Md + "EncryptionMethod");
            Assert.Equal(new[] { EncryptedXml.XmlEncAES256Url, EncryptedXml.XmlEncRSAOAEPUrl }, methods.Select(x => (string?)x.Attribute("Algorithm")));

            SsoDescriptorType read;
            if (identityProvider)
            {
                var idp = new EntityDescriptor().ReadIdPSsoDescriptor(document.OuterXml).IdPSsoDescriptor;
                Assert.True(idp.WantAuthnRequestsSigned);
                var sso = Assert.Single(idp.SingleSignOnServices);
                Assert.Equal(ProtocolBindings.HttpRedirect, sso.Binding);
                Assert.Equal(Login, sso.Location);
                read = idp;
            }
            else
            {
                var sp = new EntityDescriptor().ReadSPSsoDescriptor(document.OuterXml).SPSsoDescriptor;
                Assert.True(sp.WantAssertionsSigned);
                Assert.True(sp.AuthnRequestsSigned);
                Assert.Collection(sp.AssertionConsumerServices,
                    first =>
                    {
                        Assert.True(first.IsDefault);
                        Assert.Equal(0, first.Index);
                        Assert.Equal(Login, first.Location);
                    },
                    second =>
                    {
                        Assert.False(second.IsDefault);
                        Assert.Equal(1, second.Index);
                        Assert.Equal(ProtocolBindings.HttpArtifact, second.Binding);
                    });
                read = sp;
            }
            using var advertisedSigning = Assert.Single(read.SigningCertificates);
            using var advertisedEncryption = Assert.Single(read.EncryptionCertificates);
            Assert.Equal(signing.RawData, advertisedSigning.RawData);
            Assert.Equal(encryption.RawData, advertisedEncryption.RawData);
            Assert.Equal(NameIdentifierFormats.Persistent, Assert.Single(read.NameIDFormats));
            var ars = Assert.Single(read.ArtifactResolutionServices);
            Assert.Equal(257, ars.Index);
            Assert.Equal(Resolve, ars.Location);
            Assert.True(ars.IsDefault);
            var slo = Assert.Single(read.SingleLogoutServices);
            Assert.Equal(Logout, slo.Location);
            Assert.Equal(new Uri(Logout, "/reply"), slo.ResponseLocation);
        }

        [Fact]
        public void AggregateSignatureCoversTheOrderedEntitiesAndFederationExtension()
        {
            using var certificate = TestCertificates.CreateRsa();
            var config = new Saml2Configuration { Issuer = "urn:test:first", SigningCertificate = certificate };
            var first = new EntityDescriptor(config);
            var second = new EntityDescriptor(new Saml2Configuration { Issuer = "urn:test:second" });
            var federation = new EntitiesDescriptor(config, new[] { first, second }, "federation")
            {
                ValidUntil = 1,
                Extensions = new Schemas.Metadata.Extensions()
            };
            XName category = XName.Get("Category", "urn:test:metadata");
            federation.Extensions.Element.Add(new XElement(category, "partners"));
            var xml = new Saml2Metadata(federation).CreateMetadata().XmlDocument;
            var root = XElement.Parse(xml.OuterXml);
            Assert.Equal(Md + "EntitiesDescriptor", root.Name);
            Assert.Equal("federation", (string?)root.Attribute("Name"));
            Assert.Equal(federation.IdAsString, (string?)root.Attribute("ID"));
            Assert.True((DateTimeOffset)root.Attribute("validUntil")! > DateTimeOffset.UtcNow);
            Assert.Equal("partners", root.Element(Md + "Extensions")!.Element(category)!.Value);
            Assert.Equal(new[] { first.EntityId, second.EntityId }, root.Elements(Md + "EntityDescriptor").Select(e => (string?)e.Attribute("entityID")));
            var verifier = new SignedXml(xml);
            verifier.LoadXml(xml.DocumentElement!["Signature", SignedXml.XmlDsigNamespaceUrl]!);
            Assert.True(verifier.CheckSignature(certificate, true));
            Assert.Equal("#" + federation.IdAsString, Assert.IsType<Reference>(Assert.Single(verifier.SignedInfo!.References)).Uri);
        }

        [Fact]
        public void AttributeConsumingServicePublishesLocalisedNameAndRequiredTypedValue()
        {
            var service = new AttributeConsumingService
            {
                Index = 7,
                ServiceNames = new[] { new LocalizedNameType("Medarbejder", "da"), new LocalizedNameType("Employee", "en") },
                RequestedAttributes = new[]
                {
                    new RequestedAttribute("urn:test:role", "reader", friendlyName: "role"),
                    new RequestedAttribute("urn:test:email", isRequired: false)
                }
            };
            var entity = new EntityDescriptor(new Saml2Configuration { Issuer = "urn:test:sp" })
            {
                SPSsoDescriptor = new SPSsoDescriptor
                {
                    AssertionConsumerServices = new[] { new AssertionConsumerService { Binding = ProtocolBindings.HttpPost, Location = Login } },
                    AttributeConsumingServices = new[] { service }
                }
            };
            var xml = entity.ToXElement().Element(Md + "SPSSODescriptor")!.Element(Md + "AttributeConsumingService")!;
            Assert.Equal(7, (int)xml.Attribute("index")!);
            Assert.True((bool)xml.Attribute("isDefault")!);
            Assert.Equal(new[] { ("da", "Medarbejder"), ("en", "Employee") }, xml.Elements(Md + "ServiceName").Select(e => ((string)e.Attribute(XNamespace.Xml + "lang")!, e.Value)));
            var requested = xml.Elements(Md + "RequestedAttribute").ToArray();
            Assert.Equal(2, requested.Length);
            Assert.Equal("urn:test:role", (string?)requested[0].Attribute("Name"));
            Assert.Equal("role", (string?)requested[0].Attribute("FriendlyName"));
            Assert.True((bool)requested[0].Attribute("isRequired")!);
            var value = requested[0].Element(Assertion + "AttributeValue")!;
            Assert.Equal("reader", value.Value);
            Assert.Equal("xs:string", (string?)value.Attribute(XName.Get("type", XmlSchema.InstanceNamespace)));
            Assert.Equal(XmlSchema.Namespace, value.GetNamespaceOfPrefix("xs")!.NamespaceName);
            Assert.Equal("urn:test:email", (string?)requested[1].Attribute("Name"));
            Assert.False((bool)requested[1].Attribute("isRequired")!);
            Assert.Empty(requested[1].Elements());
        }

        [Fact]
        public void IdentityProviderPublishesAllSupportedAttributeValuesInOrder()
        {
            var idp = new IdPSsoDescriptor
            {
                Attributes = new[] { new SamlAttribute("urn:test:level", new[] { "1", "2" }, friendlyName: "level") { AttributeValueType = "xs:integer" } }
            };
            var xml = idp.ToXElement().Element(Assertion + "Attribute")!;
            Assert.Equal("urn:test:level", (string?)xml.Attribute("Name"));
            Assert.Equal("level", (string?)xml.Attribute("FriendlyName"));
            var values = xml.Elements(Assertion + "AttributeValue").ToList();
            Assert.Equal(new[] { "1", "2" }, values.Select(e => e.Value));
            Assert.All(values, e =>
            {
                Assert.Equal("xs:integer", (string?)e.Attribute(XName.Get("type", XmlSchema.InstanceNamespace)));
                Assert.Equal(XmlSchema.Namespace, e.GetNamespaceOfPrefix("xs")!.NamespaceName);
            });
        }
    }
}
