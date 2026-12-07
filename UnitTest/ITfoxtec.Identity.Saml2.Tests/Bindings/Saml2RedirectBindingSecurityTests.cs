using System;
using System.Collections.Generic;
using System.Collections.Specialized;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.ServiceModel.Security;
using System.Text;
using System.Web;
using ITfoxtec.Identity.Saml2.Cryptography;
using ITfoxtec.Identity.Saml2.Schemas;
using Xunit;
using SamlHttpRequest = ITfoxtec.Identity.Saml2.Http.HttpRequest;
#if !NETFRAMEWORK
using Microsoft.AspNetCore.Http;
#endif

namespace ITfoxtec.Identity.Saml2.Tests.Bindings
{
    // These checks exercise the core request object and the two MVC request adapters.
    public class Saml2RedirectBindingSecurityTests : IClassFixture<RedirectSigningFixture>
    {
        private readonly RedirectSigningFixture signer;

        public Saml2RedirectBindingSecurityTests(RedirectSigningFixture signer)
        {
            this.signer = signer;
        }

        public static IEnumerable<object[]> MessageKindsAndEntryPoints()
        {
            foreach (RedirectMessageKind kind in Enum.GetValues(typeof(RedirectMessageKind)))
            {
                foreach (var useAdapter in new[] { false, true })
                {
                    yield return new object[] { kind, useAdapter };
                }
            }
        }

        public static IEnumerable<object[]> SubstitutionCases()
        {
            foreach (RedirectMessageKind kind in Enum.GetValues(typeof(RedirectMessageKind)))
            {
                foreach (var variant in new[] { "encoded-name", "caret", "empty-value", "equals-value" })
                {
                    foreach (var useAdapter in new[] { false, true })
                    {
                        foreach (var readFirst in new[] { false, true })
                        {
                            yield return new object[] { kind, variant, useAdapter, readFirst };
                        }
                    }
                }
            }
        }

        [Theory]
        [MemberData(nameof(SubstitutionCases))]
        public void ForgedParameterCannotReplaceSignedMessage(RedirectMessageKind kind, string variant, bool useAdapter, bool readFirst)
        {
            var messageName = MessageName(kind);
            var signedKind = variant == "encoded-name" ? kind :
                messageName == "SAMLResponse" ? RedirectMessageKind.LogoutResponse : RedirectMessageKind.LogoutRequest;
            var signedQuery = signer.Sign(Message(signedKind, "legitimate"), messageName, "trusted");
            var forgedMessage = EncodeMessage(Message(kind, "attacker"));
            var query = Substitute(signedQuery, messageName, forgedMessage, variant);
            if (variant == "encoded-name")
            {
                AssertMessage(Receive(query, kind, useAdapter, readFirst), kind, "legitimate");
            }
            else
            {
                AssertRejected(() => Receive(query, kind, useAdapter, readFirst));
            }
        }

        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public void ReplacingSignedResponseDirectlyInvalidatesSignature(bool useAdapter)
        {
            var signedQuery = signer.Sign(Message(RedirectMessageKind.LogoutResponse, "legitimate"), "SAMLResponse");
            var forged = EncodeMessage(Message(RedirectMessageKind.AuthnResponse, "attacker"));
            var query = "?SAMLResponse=" + forged + signedQuery.Substring(signedQuery.IndexOf('&'));
            Assert.Throws<InvalidSignatureException>(() => Receive(query, RedirectMessageKind.AuthnResponse, useAdapter, false));
        }

        [Theory]
        [MemberData(nameof(MessageKindsAndEntryPoints))]
        public void UnbindOnlyReadsTheMessageCoveredByTheSignature(RedirectMessageKind kind, bool useAdapter)
        {
            var name = MessageName(kind);
            var request = Request(signer.Sign(Message(kind, "legitimate"), name), useAdapter);
            // Simulate inconsistent adapter input using a marker that cannot be a SAML message.
            request.Query = new NameValueCollection(request.Query) { [name] = "not base64" };
            var message = NewMessage(kind);
            Saml2Request received = message;
            var error = Record.Exception(() => received = Unbind(request, message));
            if (error == null)
            {
                AssertMessage(received, kind, "legitimate");
            }
            else
            {
                AssertIntegrityRejection(error);
            }
        }

        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public void CapturedLogoutResponseCannotBeUsedAsAuthenticationResponse(bool useAdapter)
        {
            var captured = signer.Sign(Message(RedirectMessageKind.LogoutResponse, "legitimate"), "SAMLResponse");
            Assert.Throws<Saml2RequestException>(() => Receive(captured, RedirectMessageKind.AuthnResponse, useAdapter, true));
        }

        [Fact]
        public void UnsignedAuthenticationResponseIsRejectedByPostBinding()
        {
            var request = new SamlHttpRequest
            {
                Method = "POST",
                Form = new NameValueCollection
                {
                    ["SAMLResponse"] = Convert.ToBase64String(Encoding.UTF8.GetBytes(Message(RedirectMessageKind.AuthnResponse, "legitimate")))
                }
            };
            Assert.Throws<InvalidSignatureException>(() => new Saml2PostBinding().Unbind(request, new Saml2AuthnResponse(signer.Receiver())));
        }

        [Theory]
        [InlineData("RelayState")]
        [InlineData("SigAlg")]
        public void UnbindOnlyUsesMetadataCoveredByTheSignature(string parameter)
        {
            var query = signer.Sign(Message(RedirectMessageKind.LogoutResponse, "legitimate"), "SAMLResponse", "trusted");
            var request = Request(query, false);
            request.Query[parameter] = parameter == "RelayState" ? "marker" : RedirectSigningFixture.Sha512;
            var response = new Saml2LogoutResponse(signer.Receiver());
            var error = Record.Exception(() => request.Binding.Unbind(request, response));
            if (error == null)
            {
                Assert.Equal("trusted", request.Binding.RelayState);
            }
            else
            {
                AssertIntegrityRejection(error);
            }
        }

        [Theory]
        [MemberData(nameof(MessageKindsAndEntryPoints))]
        public void PreliminaryReadUsesTheSameMessageSourceAsUnbind(RedirectMessageKind kind, bool useAdapter)
        {
            var name = MessageName(kind);
            var request = Request(signer.Sign(Message(kind, "legitimate"), name), useAdapter);
            request.Query = new NameValueCollection(request.Query) { [name] = "not base64" };
            var message = NewMessage(kind);
            Saml2Request read = message;
            var error = Record.Exception(() => read = Read(request, message));
            if (error == null)
            {
                AssertMessage(read, kind, "legitimate");
            }
            else
            {
                AssertIntegrityRejection(error);
            }
        }

        [Fact]
        public void AbsentSignedRelayStateCannotSupplyAReturnValue()
        {
            var binding = new Saml2RedirectBinding();
            var current = signer.Sign(Message(RedirectMessageKind.LogoutResponse, "legitimate"), "SAMLResponse");
            var request = Request(current, true);
            request.Query = new NameValueCollection(request.Query) { ["RelayState"] = "marker" };
            var error = Record.Exception(() => binding.Unbind(request, new Saml2LogoutResponse(signer.Receiver())));
            if (error == null)
            {
                Assert.Null(binding.RelayState);
            }
            else
            {
                AssertIntegrityRejection(error);
            }
        }

        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public void EncodedRelayStateNameCannotInjectUnsignedReturnValue(bool useAdapter)
        {
            var signed = signer.Sign(Message(RedirectMessageKind.LogoutResponse, "legitimate"), "SAMLResponse");
            var query = "?RelayStat%65=attacker&" + signed.Substring(1);
            var request = Request(query, useAdapter);
            var response = new Saml2LogoutResponse(signer.Receiver());
            var error = Record.Exception(() => request.Binding.Unbind(request, response));
            if (error == null)
            {
                Assert.Null(request.Binding.RelayState);
            }
            else
            {
                AssertIntegrityRejection(error);
            }
        }

        [Theory]
        [InlineData("RelayState", "RelayState", false)]
        [InlineData("RelayState", "RelayState", true)]
        [InlineData("SAMLResponse", "SAMLResponse", false)]
        [InlineData("SAMLResponse", "SAMLResponse", true)]
        [InlineData("SigAlg", "SigAlg", false)]
        [InlineData("SigAlg", "SigAlg", true)]
        [InlineData("Signature", "Signature", false)]
        [InlineData("Signature", "Signature", true)]
        public void UnbindRejectsDuplicateSecurityParameters(string parameter, string duplicateName, bool useAdapter)
        {
            var query = signer.Sign(Message(RedirectMessageKind.AuthnResponse, "legitimate"), "SAMLResponse", "return=%2Ftrusted");
            var value = RawParameter(query, parameter);
            var ambiguous = "?" + duplicateName + "=" + value + "&" + query.Substring(1);
            AssertRejected(() => Receive(ambiguous, RedirectMessageKind.AuthnResponse, useAdapter, true));
        }

        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public void EncodedRelayStateNameDoesNotReplaceSignedRelayState(bool useAdapter)
        {
            var signed = signer.Sign(Message(RedirectMessageKind.AuthnResponse, "legitimate"), "SAMLResponse", "return=%2Ftrusted");
            var query = "?RelayStat%65=return%3D%252Fattacker&" + signed.Substring(1);
            var request = Request(query, useAdapter);
            var response = new Saml2AuthnResponse(signer.Receiver());

            AssertMessage(Read(request, response), RedirectMessageKind.AuthnResponse, "legitimate");
            AssertMessage(Unbind(request, response), RedirectMessageKind.AuthnResponse, "legitimate");
            Assert.Equal("return=%2Ftrusted", request.Binding.RelayState);
        }

        [Theory]
        [InlineData("SAMLResponse")]
        [InlineData("RelayState")]
        [InlineData("SigAlg")]
        [InlineData("Signature")]
        public void ChangingSignedParametersIsRejected(string parameter)
        {
            var query = signer.Sign(Message(RedirectMessageKind.AuthnResponse, "legitimate"), "SAMLResponse", "trusted");
            var replacement = new Dictionary<string, string>
            {
                ["SAMLResponse"] = "AAAA",
                ["RelayState"] = "attacker",
                ["SigAlg"] = Uri.EscapeDataString(RedirectSigningFixture.Sha512),
                ["Signature"] = Uri.EscapeDataString(Convert.ToBase64String(new byte[256]))
            };
            query = query.Replace(parameter + "=" + RawParameter(query, parameter), parameter + "=" + replacement[parameter]);
            AssertRejected(() => Receive(query, RedirectMessageKind.AuthnResponse, true, false));
        }

        [Theory]
        [InlineData("Signature")]
        [InlineData("SigAlg")]
        [InlineData("SAMLResponse")]
        public void MissingRequiredParameterIsRejected(string parameter)
        {
            var query = signer.Sign(Message(RedirectMessageKind.AuthnResponse, "legitimate"), "SAMLResponse");
            query = "?" + string.Join("&", query.Substring(1).Split('&').Where(p => !p.StartsWith(parameter + "=", StringComparison.Ordinal)));
            AssertRejected(() => Receive(query, RedirectMessageKind.AuthnResponse, true, true));
        }

        [Fact]
        public void UntrustedSignerIsRejected()
        {
            using (var other = new RedirectSigningFixture())
            {
                var query = other.Sign(Message(RedirectMessageKind.AuthnResponse, "legitimate"), "SAMLResponse");
                Assert.Throws<InvalidSignatureException>(() => Receive(query, RedirectMessageKind.AuthnResponse, true, true));
            }
        }

        public static IEnumerable<object[]> ValidMessages()
        {
            foreach (var kind in Enum.GetValues(typeof(RedirectMessageKind)).Cast<RedirectMessageKind>())
            {
                foreach (var useAdapter in new[] { false, true })
                {
                    foreach (var relayState in new[] { string.Empty, "return=%2Fstart%3Fa%3D1%26b%3D2&text=space + % ? =" })
                    {
                        foreach (var reverseOrder in new[] { false, true })
                        {
                            yield return new object[] { kind, useAdapter, relayState, reverseOrder };
                        }
                    }
                }
            }
        }

        [Theory]
        [MemberData(nameof(ValidMessages))]
        public void ValidSignedMessagesPreserveProtocolValues(RedirectMessageKind kind, bool useAdapter, string relayState, bool reverseOrder)
        {
            var xml = Message(kind, "legitimate");
            var query = signer.Sign(xml, MessageName(kind), relayState);
            if (reverseOrder)
            {
                query = "?tenant=example&" + string.Join("&", query.Substring(1).Split('&').Reverse());
            }
            var request = Request(query, useAdapter);
            var message = NewMessage(kind);
            AssertMessage(Read(request, message), kind, "legitimate");
            var received = Unbind(request, message);
            Assert.Equal("urn:redirect-test:partner", received.Issuer);
            if (relayState.Length == 0)
            {
                Assert.Null(request.Binding.RelayState);
            }
            else
            {
                Assert.Equal(relayState, request.Binding.RelayState);
            }
            AssertMessage(received, kind, "legitimate");
        }

        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public void SignatureVerificationUsesOriginalPercentEncoding(bool useAdapter)
        {
            // Lower-case escapes, escaped unreserved characters, and '+' for space are signed as sent.
            var encodedMessage = EncodeMessage(Message(RedirectMessageKind.AuthnResponse, "legitimate"));
            var encodedRelayState = "%74rusted+value%2f";
#if NETFRAMEWORK
            // System.Web's existing adapter uses Uri.Query, which normalises escaped unreserved characters.
            if (useAdapter)
            {
                encodedRelayState = "trusted+value%2f";
            }
#endif
            var encodedAlgorithm = Uri.EscapeDataString(RedirectSigningFixture.Sha256)
                .Replace("%3A", "%3a").Replace("%2F", "%2f");
            var signed = "SAMLResponse=" + encodedMessage + "&RelayState=" + encodedRelayState +
                "&SigAlg=" + encodedAlgorithm;
            var query = signer.SignEncoded(signed);
            var request = Request(query, useAdapter);
            Unbind(request, NewMessage(RedirectMessageKind.AuthnResponse));
            Assert.Equal("trusted value/", request.Binding.RelayState);
        }

        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public void UnsignedAuthnRequestRemainsSupportedWhenSignaturesAreOptional(bool useAdapter)
        {
            var query = "?SAMLRequest=" + EncodeMessage(Message(RedirectMessageKind.AuthnRequest, "legitimate")) + "&RelayState=trusted";
            var config = signer.Receiver();
            config.SignAuthnRequest = false;
            var request = Request(query, useAdapter);
            var message = new Saml2AuthnRequest(config);
            var received = request.Binding.Unbind(request, message);
            Assert.Equal("legitimate", Assert.IsType<Saml2AuthnRequest>(received).Subject.NameID.ID);
            Assert.Equal("trusted", request.Binding.RelayState);
        }

        [Fact]
        public void UnsignedAuthnRequestIsRejectedWhenSignatureIsRequired()
        {
            var query = "?SAMLRequest=" + EncodeMessage(Message(RedirectMessageKind.AuthnRequest, "legitimate"));
            AssertRejected(() => Receive(query, RedirectMessageKind.AuthnRequest, true, true));
        }

        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public void CertificateRolloverAcceptsEitherTrustedKey(bool trustedKeyFirst)
        {
            using (var other = new RedirectSigningFixture())
            {
                var config = other.Receiver();
                config.SignatureValidationCertificates.Insert(trustedKeyFirst ? 0 : 1, signer.Receiver().SignatureValidationCertificates[0]);
                var request = Request(signer.Sign(Message(RedirectMessageKind.AuthnResponse, "legitimate"), "SAMLResponse"), true);
                var response = new Saml2AuthnResponse(config);
                AssertMessage(request.Binding.Unbind(request, response), RedirectMessageKind.AuthnResponse, "legitimate");
            }
        }

        private Saml2Request Receive(string query, RedirectMessageKind kind, bool useAdapter, bool readFirst)
        {
            var request = Request(query, useAdapter);
            var message = NewMessage(kind);
            if (readFirst)
            {
                Read(request, message);
            }
            return Unbind(request, message);
        }

        private Saml2Request NewMessage(RedirectMessageKind kind)
        {
            var config = signer.Receiver();
            switch (kind)
            {
                case RedirectMessageKind.AuthnResponse: return new Saml2AuthnResponse(config);
                case RedirectMessageKind.LogoutResponse: return new Saml2LogoutResponse(config);
                case RedirectMessageKind.LogoutRequest: return new Saml2LogoutRequest(config);
                case RedirectMessageKind.AuthnRequest: return new Saml2AuthnRequest(config);
                default: throw new ArgumentOutOfRangeException(nameof(kind));
            }
        }

        private static Saml2Request Read(SamlHttpRequest request, Saml2Request message)
        {
            if (message is Saml2Response response)
            {
                return request.Binding.ReadSamlResponse(request, response);
            }
            return request.Binding.ReadSamlRequest(request, message);
        }

        private static Saml2Request Unbind(SamlHttpRequest request, Saml2Request message)
        {
            if (message is Saml2Response response)
            {
                return request.Binding.Unbind(request, response);
            }
            return request.Binding.Unbind(request, message);
        }

        private static SamlHttpRequest Request(string query, bool useAdapter)
        {
            if (useAdapter)
            {
#if NETFRAMEWORK
                var request = new HttpRequest("", "https://sp.example.test/acs" + query, query.Substring(1)) { ContentEncoding = Encoding.UTF8 };
                return ITfoxtec.Identity.Saml2.Mvc.HttpRequestExtensions.ToGenericHttpRequest(new HttpRequestWrapper(request), validate: true);
#else
                var context = new DefaultHttpContext();
                context.Request.Method = "GET";
                context.Request.QueryString = new QueryString(query);
                return ITfoxtec.Identity.Saml2.MvcCore.HttpRequestExtensions.ToGenericHttpRequest(context.Request, validate: true);
#endif
            }

            // Mirror the MVC Core adapter's first-value treatment of duplicate query keys.
            var parsed = HttpUtility.ParseQueryString(query);
            var firstValues = new NameValueCollection();
            foreach (var key in parsed.AllKeys)
            {
                var values = parsed.GetValues(key) ?? throw new InvalidOperationException("Missing query value for " + key);
                firstValues.Add(key, values[0]);
            }
            return new SamlHttpRequest { Method = "GET", QueryString = query, Query = firstValues, Binding = new Saml2RedirectBinding() };
        }

        private static void AssertRejected(Action receive)
        {
            var error = Record.Exception(receive);
            Assert.NotNull(error);
            // Parsing and signature rejection can occur at different public entry points.
            // Runtime faults such as NullReferenceException must not count as protection.
            Assert.True(error is InvalidSignatureException || error is Saml2BindingException ||
                error is Saml2RequestException || error is InvalidDataException || error is FormatException ||
                error.GetType() == typeof(ArgumentException), "Unexpected rejection: " + error);
        }

        private static void AssertIntegrityRejection(Exception error)
        {
            Assert.True(error is InvalidSignatureException || error is Saml2BindingException ||
                error is Saml2RequestException || error is InvalidDataException,
                "Expected an integrity check to reject the request before reading the inconsistent value. Actual: " + error);
        }

        private static string Substitute(string signedQuery, string messageName, string forged, string variant)
        {
            switch (variant)
            {
                case "encoded-name":
                    var encodedName = messageName.Substring(0, messageName.Length - 1) +
                        (messageName.EndsWith("e", StringComparison.Ordinal) ? "%65" : "%74");
                    return "?" + encodedName + "=" + forged + "&" + signedQuery.Substring(1);
                case "caret": return "?" + messageName + "=" + forged + "&x=^" + signedQuery;
                case "empty-value": return "?" + messageName + "=" + forged + "&x=&y=" + signedQuery;
                case "equals-value": return "?" + messageName + "=" + forged + "&x==" + signedQuery;
                default: throw new ArgumentOutOfRangeException(nameof(variant));
            }
        }

        private static string RawParameter(string query, string name)
        {
            return query.Substring(1).Split('&').Single(p => p.StartsWith(name + "=", StringComparison.Ordinal)).Substring(name.Length + 1);
        }

        private static string MessageName(RedirectMessageKind kind)
        {
            return kind == RedirectMessageKind.AuthnResponse || kind == RedirectMessageKind.LogoutResponse ? "SAMLResponse" : "SAMLRequest";
        }

        internal static string EncodeMessage(string xml)
        {
            using (var buffer = new MemoryStream())
            {
                using (var deflate = new DeflateStream(buffer, CompressionMode.Compress, true))
                {
                    var bytes = Encoding.UTF8.GetBytes(xml);
                    deflate.Write(bytes, 0, bytes.Length);
                }
                return Uri.EscapeDataString(Convert.ToBase64String(buffer.ToArray()));
            }
        }

        private static string Message(RedirectMessageKind kind, string subject)
        {
            var issued = DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture);
            var expires = DateTime.UtcNow.AddMinutes(10).ToString("o", CultureInfo.InvariantCulture);
            var id = "_" + Guid.NewGuid().ToString("N");
            var element = kind == RedirectMessageKind.AuthnResponse ? "Response" : kind.ToString();
            var inResponseTo = kind == RedirectMessageKind.LogoutResponse
                ? " InResponseTo=\"_" + subject + "\""
                : string.Empty;
            var start = $"<samlp:{element} xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" " +
                $"xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"{id}\" " +
                $"Version=\"2.0\" IssueInstant=\"{issued}\" Destination=\"https://sp.example.test/acs\"{inResponseTo}>";
            var issuer = "<saml:Issuer>urn:redirect-test:partner</saml:Issuer>";
            var status = "<samlp:Status><samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\" /></samlp:Status>";
            string content;
            switch (kind)
            {
                case RedirectMessageKind.AuthnResponse:
                    content = status + $@"<saml:Assertion ID=""_{Guid.NewGuid():N}"" Version=""2.0"" IssueInstant=""{issued}"">
                        {issuer}<saml:Subject><saml:NameID>{subject}</saml:NameID>
                        <saml:SubjectConfirmation Method=""urn:oasis:names:tc:SAML:2.0:cm:bearer""><saml:SubjectConfirmationData NotOnOrAfter=""{expires}"" Recipient=""https://sp.example.test/acs"" /></saml:SubjectConfirmation></saml:Subject>
                        <saml:Conditions NotOnOrAfter=""{expires}""><saml:AudienceRestriction><saml:Audience>urn:redirect-test:sp</saml:Audience></saml:AudienceRestriction></saml:Conditions>
                        <saml:AuthnStatement AuthnInstant=""{issued}"" SessionIndex=""{subject}-session""><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>
                        <saml:AttributeStatement><saml:Attribute Name=""{ClaimTypes.Role}""><saml:AttributeValue>{subject}-role</saml:AttributeValue></saml:Attribute></saml:AttributeStatement>
                        </saml:Assertion>";
                    break;
                case RedirectMessageKind.LogoutResponse:
                    content = "<samlp:Extensions><subject xmlns=\"urn:test:extra\">" + subject + "</subject></samlp:Extensions>" + status;
                    break;
                case RedirectMessageKind.LogoutRequest:
                    content = "<saml:NameID>" + subject + "</saml:NameID><samlp:SessionIndex>" + subject + "-session</samlp:SessionIndex>";
                    break;
                case RedirectMessageKind.AuthnRequest:
                    content = "<saml:Subject><saml:NameID>" + subject + "</saml:NameID></saml:Subject>";
                    break;
                default: throw new ArgumentOutOfRangeException(nameof(kind));
            }
            return start + issuer + content + "</samlp:" + element + ">";
        }

        private static void AssertMessage(Saml2Request message, RedirectMessageKind kind, string subject)
        {
            switch (kind)
            {
                case RedirectMessageKind.AuthnResponse:
                    var authn = Assert.IsType<Saml2AuthnResponse>(message);
                    Assert.Equal(subject, authn.NameId.Value);
                    Assert.Equal(subject, Assert.IsType<Claim>(authn.ClaimsIdentity.FindFirst(ClaimTypes.NameIdentifier)).Value);
                    Assert.Equal(subject + "-role", Assert.IsType<Claim>(authn.ClaimsIdentity.FindFirst(ClaimTypes.Role)).Value);
                    Assert.Equal(subject + "-session", authn.SessionIndex);
                    break;
                case RedirectMessageKind.LogoutResponse:
                    var logoutResponse = Assert.IsType<Saml2LogoutResponse>(message);
                    Assert.Equal(Saml2StatusCodes.Success, logoutResponse.Status);
                    Assert.Equal("_" + subject, logoutResponse.InResponseToAsString);
                    Assert.Equal(subject, message.Extensions.Element.Value);
                    break;
                case RedirectMessageKind.LogoutRequest:
                    var logout = Assert.IsType<Saml2LogoutRequest>(message);
                    Assert.Equal(subject, logout.NameId.Value);
                    Assert.Equal(subject + "-session", logout.SessionIndex);
                    break;
                case RedirectMessageKind.AuthnRequest:
                    Assert.Equal(subject, Assert.IsType<Saml2AuthnRequest>(message).Subject.NameID.ID);
                    break;
            }
        }
    }

    public enum RedirectMessageKind
    {
        AuthnResponse,
        LogoutResponse,
        LogoutRequest,
        AuthnRequest
    }

    public sealed class RedirectSigningFixture : IDisposable
    {
        internal const string Sha256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
        internal const string Sha512 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512";
        private readonly RSA key;
        private readonly X509Certificate2 certificate;

        public RedirectSigningFixture()
        {
            key = RSA.Create();
            key.KeySize = 2048;
            var request = new CertificateRequest("CN=Redirect binding unit test", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        }

        internal Saml2Configuration Receiver()
        {
            var config = new Saml2Configuration
            {
                Issuer = "urn:redirect-test:sp",
                AllowedIssuer = "urn:redirect-test:partner",
                SignAuthnRequest = true,
                CertificateValidationMode = X509CertificateValidationMode.None
            };
            config.SignatureValidationCertificates.Add(certificate);
            config.SignatureValidationAlgorithms.Add(Sha256);
            config.SignatureValidationAlgorithms.Add(Sha512);
            config.AllowedAudienceUris.Add(config.Issuer);
            return config;
        }

        internal string Sign(string xml, string messageName, string relayState = "")
        {
            var input = messageName + "=" + Saml2RedirectBindingSecurityTests.EncodeMessage(xml);
            if (relayState.Length > 0)
            {
                input += "&RelayState=" + Uri.EscapeDataString(relayState);
            }
            return SignEncoded(input + "&SigAlg=" + Uri.EscapeDataString(Sha256));
        }

        internal string SignEncoded(string input)
        {
            var signature = key.SignData(Encoding.UTF8.GetBytes(input), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            return "?" + input + "&Signature=" + Uri.EscapeDataString(Convert.ToBase64String(signature));
        }

        public void Dispose()
        {
            certificate.Dispose();
            key.Dispose();
        }
    }
}
