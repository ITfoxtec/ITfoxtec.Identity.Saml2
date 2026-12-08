using System;
using System.Collections.Specialized;
using System.IO;
using System.Security.Claims;
using System.Text;
using System.Threading;
using System.Web;
using System.Web.Mvc;
using System.Xml.Linq;
using ITfoxtec.Identity.Saml2.Schemas;
using ITfoxtec.Identity.Saml2.Schemas.Metadata;
using Xunit;

namespace ITfoxtec.Identity.Saml2.Mvc.Tests
{
    public class MvcBindingTests
    {
        private static readonly Uri Endpoint = new Uri("https://sp.example.test/saml");

        [Theory]
        [InlineData("GET", "?SAMLRequest=request", typeof(Saml2RedirectBinding))]
        [InlineData("GET", "?SAMLart=artifact", typeof(Saml2ArtifactBinding))]
        [InlineData("POST", "?RelayState=state", typeof(Saml2PostBinding))]
        public void RequestAdapterPreservesTransportAndSelectsBinding(string method, string query, Type bindingType)
        {
            var request = new WebRequest(method, query);
            request.Form.Add("SAMLResponse", "response");
            var result = request.ToGenericHttpRequest(validate: true);

            Assert.IsType(bindingType, result.Binding);
            Assert.Equal(method, result.Method);
            Assert.Equal(query, result.QueryString);
            Assert.Equal(request.QueryString.ToString(), result.Query.ToString());
            Assert.Equal(method == "POST" ? "response" : null, result.Form?["SAMLResponse"]);
        }

        [Fact]
        public void GetWithDuplicateSignatureIsRejectedDuringBindingSelection()
        {
            var request = new WebRequest("GET", "?Signature=a&Signature=b");
            Assert.Throws<InvalidDataException>(() => request.ToGenericHttpRequest());
        }

        [Theory]
        [InlineData("SAMLRequest", "SAMLRequest")]
        [InlineData("SAMLResponse", "SAMLResponse")]
        [InlineData("SAMLart", "SAMLart")]
        [InlineData("RelayState", "RelayState")]
        [InlineData("RelayState", "relaystate")]
        [InlineData("SigAlg", "SigAlg")]
        [InlineData("Signature", "Signature")]
        [InlineData("SAMLRequest", "SAMLResponse")]
        public void PostAdapterRejectsAmbiguousFormFields(string first, string second)
        {
            var request = new WebRequest("POST", "");
            request.Form.Add(first, "a");
            request.Form.Add(second, "a");
            Assert.Throws<InvalidDataException>(() => request.ToGenericHttpRequest());
        }

        [Fact]
        public void PostIgnoresFieldsGroupedUnderIncorrectSpelling()
        {
            var request = new WebRequest("POST", "");
            request.Form.Add(HttpUtility.ParseQueryString("SAMLart=artifact&relaystate=a&RelayState=b&samlrequest=a&SAMLRequest=b"));
            var incoming = request.ToGenericHttpRequest();
            Assert.False(incoming.Binding.IsRequest(incoming));
            var binding = new Saml2ArtifactBinding();
            var received = new Saml2ArtifactResolve(new Saml2Configuration());
            binding.ReadSamlResponse(incoming, received);
            Assert.Equal("artifact", received.Artifact);
            Assert.Null(binding.RelayState);
        }

        [Fact]
        public void PostAdapterAllowsRepeatedUnrelatedFieldsAndLiteralComma()
        {
            var request = new WebRequest("POST", "");
            request.Form.Add("option", "one");
            request.Form.Add("option", "two");
            request.Form.Add("RelayState", "one,two");

            Assert.Equal("one,two", request.ToGenericHttpRequest(validate: true).Form["RelayState"]);
        }

        [Fact]
        public void GetQueryLengthIsCheckedBeforeBindingSelection()
        {
            var query = "?SAMLart=".PadRight(Saml2Constants.RequestResponseMaxLength, 'x');
            var atLimit = new WebRequest("GET", query);
            Assert.IsType<Saml2ArtifactBinding>(atLimit.ToGenericHttpRequest(validate: true).Binding);

            var overLimit = new WebRequest("GET", "?SAMLart=a&SAMLart=b&padding=".PadRight(Saml2Constants.RequestResponseMaxLength + 1, 'x'));
            Assert.Throws<Saml2RequestException>(() => overLimit.ToGenericHttpRequest(validate: true));
        }

        [Theory]
        [InlineData(0)]
        [InlineData(1)]
        public void PostFormLimitCountsOnlyQueryAndFieldNames(int excess)
        {
            const string query = "?tenant=a";
            var fieldName = new string('n', Saml2Constants.RequestResponseMaxLength - query.Length - "SAMLResponse".Length + excess);
            var response = new string('A', Saml2Constants.RequestResponseMaxLength + 4);
            var request = new WebRequest("POST", query);
            request.Form.Add(fieldName, "option");
            request.Form.Add("SAMLResponse", response);

            if (excess == 0)
            {
                Assert.Equal(response, request.ToGenericHttpRequest(validate: true).Form["SAMLResponse"]);
            }
            else
            {
                Assert.Throws<Saml2RequestException>(() => request.ToGenericHttpRequest(validate: true));
            }
        }

        [Theory]
        [InlineData(0)]
        [InlineData(1)]
        public void SoapBodySizeLimitIsInclusive(int excess)
        {
            var body = new string('x', Saml2Constants.RequestResponseMaxLength + excess);
            var request = new WebRequest("POST", "", body);
            if (excess == 0)
            {
                Assert.Equal(body, request.ToGenericHttpRequest(readBodyAsString: true, validate: true).Body);
            }
            else
            {
                Assert.Throws<Saml2RequestException>(() => request.ToGenericHttpRequest(readBodyAsString: true, validate: true));
            }
        }

        [Fact]
        public void ActionResultsReturnBoundRedirectAndPostMessages()
        {
            var config = new Saml2Configuration { Issuer = "urn:test:sp", SingleSignOnDestination = Endpoint };
            var login = new Saml2AuthnRequest(config);
            var redirect = new Saml2RedirectBinding().Bind(login);
            var redirectResult = Assert.IsType<RedirectResult>(redirect.ToActionResult());
            Assert.Equal(redirect.RedirectLocation.OriginalString, redirectResult.Url);
            Assert.False(redirectResult.Permanent);

            var post = new Saml2PostBinding().Bind(login);
            Assert.Contains("SAMLRequest", post.PostContent);
            Assert.Equal(post.PostContent, Assert.IsType<ContentResult>(post.ToActionResult()).Content);
        }

        [Fact]
        public void XmlActionResultsReturnUtf8MetadataAndSoap()
        {
            var config = new Saml2Configuration { Issuer = "urn:test:sp" };
            var metadata = new Saml2Metadata(new EntityDescriptor(config)).CreateMetadata();
            var result = Assert.IsType<ContentResult>(metadata.ToActionResult());
            Assert.Equal("text/xml", result.ContentType);
            Assert.Equal(Encoding.UTF8, result.ContentEncoding);
            Assert.Equal(config.Issuer, (string)XElement.Parse(result.Content).Attribute("entityID"));

            var envelope = new Saml2SoapEnvelope().Bind(new Saml2ArtifactResponse(config, new Saml2LogoutResponse(config)));
            var soap = Assert.IsType<ContentResult>(envelope.ToActionResult());
            Assert.Equal("text/xml; charset=\"utf-8\"", soap.ContentType);
            Assert.Equal(Encoding.UTF8, soap.ContentEncoding);
            Assert.Equal(envelope.SoapResponseXml, soap.Content);
        }

        [Theory]
        [InlineData(true, Saml2StatusCodes.Success, "Authenticated user")]
        [InlineData(false, Saml2StatusCodes.Responder, "Responder")]
        [InlineData(false, Saml2StatusCodes.Success, "Claims Identity")]
        public void CreateSessionRejectsInvalidAuthenticationState(bool signedIn, Saml2StatusCodes status, string reason)
        {
            var original = Thread.CurrentPrincipal;
            try
            {
                Thread.CurrentPrincipal = new ClaimsPrincipal(new ClaimsIdentity(signedIn ? "cookie" : null));
                var response = new Saml2AuthnResponse(new Saml2Configuration())
                {
                    Status = status,
                    ClaimsIdentity = new ClaimsIdentity()
                };
                var error = Assert.Throws<InvalidOperationException>(() => response.CreateSession());
                Assert.Contains(reason, error.Message);
            }
            finally
            {
                Thread.CurrentPrincipal = original;
            }
        }

        [Fact]
        public void FailedLogoutResponseKeepsSession()
        {
            var response = new Saml2LogoutResponse(new Saml2Configuration()) { Status = Saml2StatusCodes.Responder };
            Assert.False(response.DeleteSession());
        }

        private sealed class WebRequest : HttpRequestBase
        {
            public WebRequest(string method, string query, string body = "")
            {
                HttpMethod = method;
                RawUrl = Endpoint.AbsolutePath + query;
                QueryString = HttpUtility.ParseQueryString(query);
                InputStream = new MemoryStream(Encoding.UTF8.GetBytes(body));
            }

            public override string HttpMethod { get; }
            public override Uri Url => new Uri(Endpoint, RawUrl);
            public override string RawUrl { get; }
            public override NameValueCollection QueryString { get; }
            public override NameValueCollection Form { get; } = new NameValueCollection();
            public override Stream InputStream { get; }
        }
    }
}
