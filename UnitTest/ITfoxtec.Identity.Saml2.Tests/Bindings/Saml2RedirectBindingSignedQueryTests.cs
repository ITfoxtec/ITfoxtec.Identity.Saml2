using ITfoxtec.Identity.Saml2.Cryptography;
using ITfoxtec.Identity.Saml2.Http;
using ITfoxtec.Identity.Saml2.Schemas;
using System.Collections.Specialized;
using System.Globalization;
using System.IO.Compression;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.ServiceModel.Security;
using System.Text;
using System.Web;

namespace ITfoxtec.Identity.Saml2.Tests.Bindings
{
    // A redirect-bound message is trusted only through its query string signature, so the message the
    // binding reads must be the one the signature covers, whatever else the query string carries.
    public class Saml2RedirectBindingSignedQueryTests
    {
        private const string SamlNamespace = "urn:oasis:names:tc:SAML:2.0:assertion";
        private const string ProtocolNamespace = "urn:oasis:names:tc:SAML:2.0:protocol";
        private const string IdpIssuer = "https://redirect-idp.example.test";
        private const string SpIssuer = "https://redirect-sp.example.test";
        private const string Subject = "legitimate@example.test";
        private const string ForgedSubject = "forged-admin@example.test";
        private const string RelayStateWithReservedCharacters = "return=/home?tab=1&x=a b+c";

        // How the host fills HttpRequest.Query: System.Web's HttpUtility (ITfoxtec.Identity.Saml2.Mvc), or
        // ASP.NET Core's Request.Query with the first value of each name (ITfoxtec.Identity.Saml2.MvcCore).
        public enum QueryParser
        {
            SystemWeb,
            AspNetCore
        }

        // Each lead makes the query's first '?' unusable to a pattern that looks for "?name=value&name=value".
        public static IEnumerable<object[]> ForgedLeads()
        {
            foreach (var lead in new[] { "&", "=x&", "^x=y&", "x=y=z&" })
            {
                foreach (var parser in Enum.GetValues<QueryParser>())
                {
                    yield return new object[] { lead, parser };
                }
            }
        }

        public static IEnumerable<object[]> DuplicatedParameters()
        {
            foreach (var name in new[] { "SAMLResponse", "RelayState", "SigAlg", "Signature" })
            {
                foreach (var duplicateFirst in new[] { false, true })
                {
                    foreach (var parser in Enum.GetValues<QueryParser>())
                    {
                        yield return new object[] { name, duplicateFirst, parser };
                    }
                }
            }
        }

        public static IEnumerable<object?[]> RelayStatesAndParsers()
        {
            foreach (var relayState in new[] { null, "app-state", RelayStateWithReservedCharacters })
            {
                foreach (var parser in Enum.GetValues<QueryParser>())
                {
                    yield return new object?[] { relayState, parser };
                }
            }
        }

        [Theory]
        [MemberData(nameof(ForgedLeads))]
        public void Unbind_RefusesForgedAuthnResponseBesideSignedLogoutResponse(string lead, QueryParser parser)
        {
            using var idpCertificate = CreateCertificate();
            var genuine = LibrarySignedLogoutResponseQuery(idpCertificate, "app-state");
            var forged = Uri.EscapeDataString(Deflate(CreateAuthnResponseXml(ForgedSubject)));
            var request = CreateGetRequest($"?{lead}SAMLResponse={forged}&a=b?{genuine}", parser);
            Assert.Equal(Uri.UnescapeDataString(forged), request.Query["SAMLResponse"]);

            var response = new Saml2AuthnResponse(CreateSpConfiguration(idpCertificate));

            Assert.Throws<InvalidSignatureException>(() => new Saml2RedirectBinding().Unbind(request, response));
            Assert.Null(response.ClaimsIdentity);
        }

        [Theory]
        [MemberData(nameof(ForgedLeads))]
        public void Unbind_RefusesForgedAuthnRequestBesideSignedAuthnRequest(string lead, QueryParser parser)
        {
            using var spCertificate = CreateCertificate();
            var genuine = LibrarySignedAuthnRequestQuery(spCertificate, "app-state");
            var forgedXml = $"""<samlp:AuthnRequest xmlns:samlp="{ProtocolNamespace}" ID="_{Guid.NewGuid():N}" Version="2.0" IssueInstant="{DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture)}" AssertionConsumerServiceURL="https://attacker.example.test/acs"><saml:Issuer xmlns:saml="{SamlNamespace}">{SpIssuer}</saml:Issuer></samlp:AuthnRequest>""";
            var forged = Uri.EscapeDataString(Deflate(forgedXml));
            var request = CreateGetRequest($"?{lead}SAMLRequest={forged}&a=b?{genuine}", parser);
            Assert.Equal(Uri.UnescapeDataString(forged), request.Query["SAMLRequest"]);

            var authnRequest = new Saml2AuthnRequest(CreateIdpConfiguration(spCertificate));

            Assert.Throws<InvalidSignatureException>(() => new Saml2RedirectBinding().Unbind(request, authnRequest));
            Assert.NotEqual("https://attacker.example.test/acs", authnRequest.AssertionConsumerServiceUrl?.OriginalString);
        }

        [Theory]
        [InlineData(QueryParser.SystemWeb)]
        [InlineData(QueryParser.AspNetCore)]
        public void Unbind_RefusesUnsignedRelayStateBesideSignedLogoutResponse(QueryParser parser)
        {
            using var idpCertificate = CreateCertificate();
            var genuine = LibrarySignedLogoutResponseQuery(idpCertificate, null);
            var genuineMessage = genuine.Substring(0, genuine.IndexOf('&'));
            var request = CreateGetRequest($"?&{genuineMessage}&RelayState=forged&a=b?{genuine}", parser);
            Assert.Equal("forged", request.Query["RelayState"]);

            var binding = new Saml2RedirectBinding();

            Assert.Throws<InvalidSignatureException>(() => binding.Unbind(request, new Saml2LogoutResponse(CreateSpConfiguration(idpCertificate))));
            Assert.Null(binding.RelayState);
        }

        [Theory]
        [MemberData(nameof(DuplicatedParameters))]
        public void Unbind_RefusesDuplicatedSignedQueryParameter(string name, bool duplicateFirst, QueryParser parser)
        {
            using var idpCertificate = CreateCertificate();
            var genuine = IndependentlySignedQuery("SAMLResponse", CreateAuthnResponseXml(Subject), "app-state", idpCertificate);
            var duplicateValue = name switch
            {
                "SAMLResponse" => Uri.EscapeDataString(Deflate(CreateAuthnResponseXml(ForgedSubject))),
                "RelayState" => "forged",
                "SigAlg" => Uri.EscapeDataString(Saml2SecurityAlgorithms.RsaSha256Signature),
                _ => Uri.EscapeDataString(Convert.ToBase64String(new byte[256]))
            };
            var duplicate = $"{name}={duplicateValue}";
            var request = CreateGetRequest(duplicateFirst ? $"?{duplicate}&{genuine}" : $"?{genuine}&{duplicate}", parser);

            var response = new Saml2AuthnResponse(CreateSpConfiguration(idpCertificate));

            Assert.Throws<InvalidDataException>(() => new Saml2RedirectBinding().Unbind(request, response));
            Assert.Null(response.ClaimsIdentity);
        }

        [Theory]
        [InlineData(QueryParser.SystemWeb)]
        [InlineData(QueryParser.AspNetCore)]
        public void Unbind_RefusesQueryWithoutSignature(QueryParser parser)
        {
            using var idpCertificate = CreateCertificate();
            var forged = Uri.EscapeDataString(Deflate(CreateAuthnResponseXml(ForgedSubject)));
            var request = CreateGetRequest($"?SAMLResponse={forged}", parser);

            var exception = Assert.Throws<Saml2BindingException>(() =>
                new Saml2RedirectBinding().Unbind(request, new Saml2AuthnResponse(CreateSpConfiguration(idpCertificate))));
            Assert.Contains("Signature", exception.Message, StringComparison.Ordinal);
        }

        [Theory]
        [InlineData(QueryParser.SystemWeb)]
        [InlineData(QueryParser.AspNetCore)]
        public void Unbind_RefusesSignatureOverAnotherMessage(QueryParser parser)
        {
            using var idpCertificate = CreateCertificate();
            var genuine = LibrarySignedLogoutResponseQuery(idpCertificate, null);
            var forged = Uri.EscapeDataString(Deflate(CreateAuthnResponseXml(ForgedSubject)));
            var signatureParameters = genuine.Substring(genuine.IndexOf("&SigAlg=", StringComparison.Ordinal));
            var request = CreateGetRequest($"?SAMLResponse={forged}{signatureParameters}", parser);

            var response = new Saml2AuthnResponse(CreateSpConfiguration(idpCertificate));

            Assert.Throws<InvalidSignatureException>(() => new Saml2RedirectBinding().Unbind(request, response));
            Assert.Null(response.ClaimsIdentity);
        }

        [Theory]
        [MemberData(nameof(RelayStatesAndParsers))]
        public void Unbind_AcceptsLogoutResponseSignedByTheLibrary(string? relayState, QueryParser parser)
        {
            using var idpCertificate = CreateCertificate();
            var request = CreateGetRequest("?" + LibrarySignedLogoutResponseQuery(idpCertificate, relayState), parser);

            var binding = new Saml2RedirectBinding();
            var logoutResponse = new Saml2LogoutResponse(CreateSpConfiguration(idpCertificate));
            binding.Unbind(request, logoutResponse);

            Assert.Equal(Saml2StatusCodes.Success, logoutResponse.Status);
            Assert.Equal(relayState, binding.RelayState);
            Assert.NotNull(binding.Signature);
        }

        [Theory]
        [MemberData(nameof(RelayStatesAndParsers))]
        public void Unbind_AcceptsAuthnRequestSignedByTheLibrary(string? relayState, QueryParser parser)
        {
            using var spCertificate = CreateCertificate();
            var request = CreateGetRequest("?" + LibrarySignedAuthnRequestQuery(spCertificate, relayState), parser);

            var binding = new Saml2RedirectBinding();
            var authnRequest = new Saml2AuthnRequest(CreateIdpConfiguration(spCertificate));
            binding.Unbind(request, authnRequest);

            Assert.Equal(SpIssuer + "/acs", authnRequest.AssertionConsumerServiceUrl.OriginalString);
            Assert.Equal(relayState, binding.RelayState);
        }

        [Theory]
        [MemberData(nameof(RelayStatesAndParsers))]
        public void Unbind_AcceptsIndependentlySignedAuthnResponse(string? relayState, QueryParser parser)
        {
            using var idpCertificate = CreateCertificate();
            var query = IndependentlySignedQuery("SAMLResponse", CreateAuthnResponseXml(Subject), relayState, idpCertificate);
            var request = CreateGetRequest("?" + query, parser);

            var binding = new Saml2RedirectBinding();
            var response = new Saml2AuthnResponse(CreateSpConfiguration(idpCertificate));
            binding.Unbind(request, response);

            Assert.Equal(Subject, response.NameId.Value);
            Assert.Equal(Subject, response.ClaimsIdentity.FindFirst(ClaimTypes.Email)?.Value);
            Assert.Equal(relayState, binding.RelayState);
        }

        [Theory]
        [InlineData(QueryParser.SystemWeb)]
        [InlineData(QueryParser.AspNetCore)]
        public void Unbind_IgnoresUnknownParametersAndAcceptsUnescapedSignaturePadding(QueryParser parser)
        {
            using var idpCertificate = CreateCertificate();
            var query = IndependentlySignedQuery("SAMLResponse", CreateAuthnResponseXml(Subject), "app-state", idpCertificate, escapeSignaturePadding: false);
            Assert.EndsWith("=", query, StringComparison.Ordinal);
            var request = CreateGetRequest($"?tenant=a&{query}&trailing=1", parser);

            var binding = new Saml2RedirectBinding();
            var response = new Saml2AuthnResponse(CreateSpConfiguration(idpCertificate));
            binding.Unbind(request, response);

            Assert.Equal(Subject, response.NameId.Value);
            Assert.Equal("app-state", binding.RelayState);
        }

        [Theory]
        [InlineData(QueryParser.SystemWeb)]
        [InlineData(QueryParser.AspNetCore)]
        public void Unbind_RefusesRequestAndResponseInTheSameQuery(QueryParser parser)
        {
            using var idpCertificate = CreateCertificate();
            var query = IndependentlySignedQuery("SAMLResponse", CreateAuthnResponseXml(Subject), "app-state", idpCertificate, escapeSignaturePadding: false);
            var request = CreateGetRequest($"?tenant=a&{query}&SAMLRequest=ignored&trailing=1", parser);

            var response = new Saml2AuthnResponse(CreateSpConfiguration(idpCertificate));
            Assert.Throws<InvalidDataException>(() => new Saml2RedirectBinding().Unbind(request, response));
            Assert.Null(response.ClaimsIdentity);
        }

        [Theory]
        [InlineData(QueryParser.SystemWeb)]
        [InlineData(QueryParser.AspNetCore)]
        public void Unbind_AcceptsLibrarySignedMessageToDestinationWithQuery(QueryParser parser)
        {
            using var idpCertificate = CreateCertificate();
            var query = LibrarySignedLogoutResponseQuery(idpCertificate, "app-state", SpIssuer + "/slo?tenant=a");
            Assert.StartsWith("tenant=a&SAMLResponse=", query, StringComparison.Ordinal);
            var request = CreateGetRequest("?" + query, parser);

            var binding = new Saml2RedirectBinding();
            var logoutResponse = new Saml2LogoutResponse(CreateSpConfiguration(idpCertificate));
            binding.Unbind(request, logoutResponse);

            Assert.Equal(Saml2StatusCodes.Success, logoutResponse.Status);
            Assert.Equal("app-state", binding.RelayState);
        }

        private static string LibrarySignedLogoutResponseQuery(X509Certificate2 idpCertificate, string? relayState, string destination = SpIssuer + "/slo")
        {
            var config = new Saml2Configuration { Issuer = IdpIssuer, SigningCertificate = idpCertificate };
            var logoutResponse = new Saml2LogoutResponse(config)
            {
                Destination = new Uri(destination),
                InResponseToAsString = "_" + Guid.NewGuid().ToString("N"),
                Status = Saml2StatusCodes.Success
            };
            var binding = new Saml2RedirectBinding { RelayState = relayState };
            binding.Bind(logoutResponse);
            return QueryWithoutQuestionMark(binding.RedirectLocation);
        }

        private static string LibrarySignedAuthnRequestQuery(X509Certificate2 spCertificate, string? relayState)
        {
            var config = new Saml2Configuration
            {
                Issuer = SpIssuer,
                SingleSignOnDestination = new Uri(IdpIssuer + "/sso"),
                SigningCertificate = spCertificate,
                SignAuthnRequest = true
            };
            var binding = new Saml2RedirectBinding { RelayState = relayState };
            binding.Bind(new Saml2AuthnRequest(config) { AssertionConsumerServiceUrl = new Uri(SpIssuer + "/acs") });
            return QueryWithoutQuestionMark(binding.RedirectLocation);
        }

        private static string QueryWithoutQuestionMark(Uri location)
        {
            var url = location.OriginalString;
            return url.Substring(url.IndexOf('?') + 1);
        }

        // Signs per SAML Bindings 3.4.4.1, independently of the library's redirect binding writer.
        private static string IndependentlySignedQuery(string messageName, string xml, string? relayState, X509Certificate2 certificate, bool escapeSignaturePadding = true)
        {
            var signed = $"{messageName}={Uri.EscapeDataString(Deflate(xml))}";
            if (relayState != null)
            {
                signed += $"&RelayState={Uri.EscapeDataString(relayState)}";
            }
            signed += $"&SigAlg={Uri.EscapeDataString(Saml2SecurityAlgorithms.RsaSha256Signature)}";

            using var key = certificate.GetRSAPrivateKey()!;
            var signature = Convert.ToBase64String(key.SignData(Encoding.UTF8.GetBytes(signed), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
            var encodedSignature = escapeSignaturePadding ? Uri.EscapeDataString(signature) : signature.Replace("+", "%2B").Replace("/", "%2F");
            return $"{signed}&Signature={encodedSignature}";
        }

        private static string Deflate(string xml)
        {
            using var output = new MemoryStream();
            using (var deflate = new DeflateStream(output, CompressionLevel.Optimal, leaveOpen: true))
            {
                var bytes = Encoding.UTF8.GetBytes(xml);
                deflate.Write(bytes, 0, bytes.Length);
            }
            return Convert.ToBase64String(output.ToArray());
        }

        private static string CreateAuthnResponseXml(string subject)
        {
            var now = DateTime.UtcNow;
            var issued = now.ToString("o", CultureInfo.InvariantCulture);
            var expires = now.AddMinutes(10).ToString("o", CultureInfo.InvariantCulture);
            return $"""
                <samlp:Response xmlns:samlp="{ProtocolNamespace}" ID="_{Guid.NewGuid():N}" Version="2.0" IssueInstant="{issued}" Destination="{SpIssuer}/acs">
                  <saml:Issuer xmlns:saml="{SamlNamespace}">{IdpIssuer}</saml:Issuer>
                  <samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success" /></samlp:Status>
                  <saml:Assertion xmlns:saml="{SamlNamespace}" ID="_{Guid.NewGuid():N}" Version="2.0" IssueInstant="{issued}">
                    <saml:Issuer>{IdpIssuer}</saml:Issuer>
                    <saml:Subject>
                      <saml:NameID>{subject}</saml:NameID>
                      <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
                        <saml:SubjectConfirmationData NotOnOrAfter="{expires}" Recipient="{SpIssuer}/acs" />
                      </saml:SubjectConfirmation>
                    </saml:Subject>
                    <saml:Conditions NotOnOrAfter="{expires}">
                      <saml:AudienceRestriction><saml:Audience>{SpIssuer}</saml:Audience></saml:AudienceRestriction>
                    </saml:Conditions>
                    <saml:AuthnStatement AuthnInstant="{issued}">
                      <saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext>
                    </saml:AuthnStatement>
                    <saml:AttributeStatement>
                      <saml:Attribute Name="{ClaimTypes.Email}"><saml:AttributeValue>{subject}</saml:AttributeValue></saml:Attribute>
                    </saml:AttributeStatement>
                  </saml:Assertion>
                </samlp:Response>
                """;
        }

        private static Saml2Configuration CreateSpConfiguration(X509Certificate2 idpCertificate)
        {
            var config = new Saml2Configuration
            {
                Issuer = SpIssuer,
                AllowedIssuer = IdpIssuer,
                CertificateValidationMode = X509CertificateValidationMode.None,
                RevocationMode = X509RevocationMode.NoCheck
            };
            config.SignatureValidationCertificates.Add(idpCertificate);
            config.AllowedAudienceUris.Add(SpIssuer);
            return config;
        }

        private static Saml2Configuration CreateIdpConfiguration(X509Certificate2 spCertificate)
        {
            var config = new Saml2Configuration
            {
                Issuer = IdpIssuer,
                AllowedIssuer = SpIssuer,
                SignAuthnRequest = true,
                CertificateValidationMode = X509CertificateValidationMode.None,
                RevocationMode = X509RevocationMode.NoCheck
            };
            config.SignatureValidationCertificates.Add(spCertificate);
            return config;
        }

        private static HttpRequest CreateGetRequest(string queryString, QueryParser parser)
        {
            return new HttpRequest
            {
                Method = "GET",
                QueryString = queryString,
                Query = parser == QueryParser.SystemWeb ? HttpUtility.ParseQueryString(queryString) : ParseFirstValues(queryString)
            };
        }

        // ASP.NET Core's QueryHelpers splitting and decoding, keeping the first value of each name as
        // ITfoxtec.Identity.Saml2.MvcCore's ToGenericHttpRequest does.
        private static NameValueCollection ParseFirstValues(string queryString)
        {
            var values = new NameValueCollection();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var query = queryString.StartsWith('?') ? queryString.Substring(1) : queryString;
            foreach (var segment in query.Split('&', StringSplitOptions.RemoveEmptyEntries))
            {
                var separatorIndex = segment.IndexOf('=');
                var name = Uri.UnescapeDataString((separatorIndex < 0 ? segment : segment.Substring(0, separatorIndex)).Replace('+', ' '));
                var value = separatorIndex < 0 ? string.Empty : Uri.UnescapeDataString(segment.Substring(separatorIndex + 1).Replace('+', ' '));
                if (seen.Add(name))
                {
                    values.Add(name, value);
                }
            }
            return values;
        }

        private static X509Certificate2 CreateCertificate()
        {
            using var key = RSA.Create(2048);
            return new CertificateRequest("CN=redirect-test", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
                .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        }
    }
}
