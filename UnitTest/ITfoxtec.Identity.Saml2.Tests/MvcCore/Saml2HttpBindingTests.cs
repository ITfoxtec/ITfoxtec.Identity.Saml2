using ITfoxtec.Identity.Saml2.MvcCore;
using ITfoxtec.Identity.Saml2.Schemas;
using ITfoxtec.Identity.Saml2.Schemas.Metadata;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Primitives;
using System.Text;

namespace ITfoxtec.Identity.Saml2.Tests.MvcCore
{
    public class Saml2HttpBindingTests
    {
        [Theory]
        [InlineData("GET", "?SAMLRequest=request", typeof(Saml2RedirectBinding))]
        [InlineData("GET", "?SAMLart=artifact", typeof(Saml2ArtifactBinding))]
        [InlineData("POST", "?RelayState=state", typeof(Saml2PostBinding))]
        public void RequestAdapterPreservesTransportAndSelectsBinding(string method, string query, Type bindingType)
        {
            var request = new DefaultHttpContext().Request;
            request.Method = method;
            request.QueryString = new QueryString(query);
            request.Form = new FormCollection(new Dictionary<string, StringValues> { ["SAMLResponse"] = "response" });
            var result = request.ToGenericHttpRequest(validate: true);
            Assert.Equal(method, result.Method);
            Assert.IsType(bindingType, result.Binding);
            Assert.Equal(query, result.QueryString);
            var parameter = Assert.Single(request.Query);
            Assert.Equal(parameter.Value.ToString(), result.Query[parameter.Key]);
            Assert.Equal(method == "POST" ? "response" : null, result.Form?["SAMLResponse"]);
        }

        [Fact]
        public void GetWithDuplicateSignatureIsRejectedDuringBindingSelection()
        {
            var request = new DefaultHttpContext().Request;
            request.Method = "GET";
            request.QueryString = new QueryString("?Signature=a&Signature=b");
            Assert.Throws<InvalidDataException>(() => request.ToGenericHttpRequest());
        }

        [Theory]
        [InlineData("SAMLRequest", "SAMLRequest")]
        [InlineData("SAMLResponse", "SAMLResponse")]
        [InlineData("SAMLart", "SAMLart")]
        [InlineData("RelayState", "RelayState")]
        [InlineData("SigAlg", "SigAlg")]
        [InlineData("Signature", "Signature")]
        [InlineData("SAMLRequest", "SAMLResponse")]
        public async Task PostAdapterRejectsAmbiguousFormFields(string first, string second)
        {
            var request = new DefaultHttpContext().Request;
            request.Method = "POST";
            request.ContentType = "application/x-www-form-urlencoded";
            request.Body = new MemoryStream(Encoding.UTF8.GetBytes($"{first}=a&{second}=a"));
            await request.ReadFormAsync();

            var asyncError = await Record.ExceptionAsync(() => request.ToGenericHttpRequestAsync());
            Assert.Multiple(
                () => Assert.IsType<InvalidDataException>(asyncError),
                () => Assert.Throws<InvalidDataException>(() => request.ToGenericHttpRequest()));
        }

        [Fact]
        public void PostAdapterPreservesRepeatedQueryAndFormValuesAndLiteralComma()
        {
            var request = new DefaultHttpContext().Request;
            request.Method = "POST";
            request.QueryString = new QueryString("?RelayState=first&RelayState=&RelayState=second");
            request.Form = new FormCollection(new Dictionary<string, StringValues>
            {
                ["option"] = new StringValues(new[] { "one", "", "two" }),
                ["RelayState"] = "one,two"
            });

            var result = request.ToGenericHttpRequest(validate: true);
            Assert.Equal("one,two", result.Form["RelayState"]);
            Assert.Equal(new[] { "one", "", "two" }, result.Form.GetValues("option"));
            Assert.Equal(new[] { "first", "", "second" }, result.Query.GetValues("RelayState"));
        }

        [Theory]
        [InlineData("RelayState", "relaystate", false, true)]
        [InlineData("relaystate", "RelayState", false, false)]
        [InlineData("relaystate", "RELAYSTATE", false, false)]
        [InlineData("RelayState", "relaystate", true, true)]
        [InlineData("relaystate", "RelayState", true, false)]
        [InlineData("samlrequest", "SAMLRequest", false, false)]
        [InlineData("SAMLRequest", "samlrequest", false, true)]
        public async Task PostUsesTheSpellingRetainedByAspNetCore(string first, string second, bool multipart, bool rejectDuplicate)
        {
            var body = multipart
                ? "--test\r\nContent-Disposition: form-data; name=\"SAMLart\"\r\n\r\nartifact\r\n" +
                  $"--test\r\nContent-Disposition: form-data; name=\"{first}\"\r\n\r\none\r\n" +
                  $"--test\r\nContent-Disposition: form-data; name=\"{second}\"\r\n\r\ntwo\r\n--test--\r\n"
                : $"SAMLart=artifact&{first}=one&{second}=two";
            var request = new DefaultHttpContext().Request;
            request.Method = "POST";
            request.ContentType = multipart ? "multipart/form-data; boundary=test" : "application/x-www-form-urlencoded";
            request.Body = new MemoryStream(Encoding.UTF8.GetBytes(body));

            var form = await request.ReadFormAsync();
            var field = Assert.Single(form, item => item.Key != "SAMLart");
            Assert.Equal(first, field.Key);
            Assert.Equal(new[] { "one", "two" }, field.Value.ToArray());
            if (rejectDuplicate)
            {
                await Assert.ThrowsAsync<InvalidDataException>(() => request.ToGenericHttpRequestAsync());
                Assert.Throws<InvalidDataException>(() => request.ToGenericHttpRequest());
                return;
            }

            var incoming = await request.ToGenericHttpRequestAsync();
            Assert.False(incoming.Binding.IsRequest(incoming));
            var binding = new Saml2ArtifactBinding();
            var received = new Saml2ArtifactResolve(new Saml2Configuration());
            binding.ReadSamlResponse(incoming, received);
            Assert.Equal("artifact", received.Artifact);
            Assert.Null(binding.RelayState);
        }

        [Fact]
        public async Task GetQueryLengthIsCheckedBeforeBindingSelection()
        {
            var request = new DefaultHttpContext().Request;
            request.Method = "GET";
            request.QueryString = new QueryString("?SAMLart=".PadRight(Saml2Constants.RequestResponseMaxLength, 'x'));
            Assert.IsType<Saml2ArtifactBinding>(request.ToGenericHttpRequest(validate: true).Binding);

            request.QueryString = new QueryString("?SAMLart=a&SAMLart=b&padding=".PadRight(Saml2Constants.RequestResponseMaxLength + 1, 'x'));
            Assert.Throws<Saml2RequestException>(() => request.ToGenericHttpRequest(validate: true));
            await Assert.ThrowsAsync<Saml2RequestException>(() => request.ToGenericHttpRequestAsync(validate: true));
        }

        [Theory]
        [InlineData(0)]
        [InlineData(1)]
        public void PostFormLimitCountsOnlyQueryAndFieldNames(int excess)
        {
            const string fieldName = "SAMLResponse";
            var query = "?tenant=".PadRight(Saml2Constants.RequestResponseMaxLength - fieldName.Length + excess, 'x');
            var response = new string('A', Saml2Constants.RequestResponseMaxLength + 4);
            var request = new DefaultHttpContext().Request;
            request.Method = "POST";
            request.QueryString = new QueryString(query);
            request.Form = new FormCollection(new Dictionary<string, StringValues> { [fieldName] = response });

            if (excess == 0)
            {
                Assert.Equal(response, request.ToGenericHttpRequest(validate: true).Form[fieldName]);
            }
            else
            {
                Assert.Throws<Saml2RequestException>(() => request.ToGenericHttpRequest(validate: true));
            }
        }

        [Theory]
        [InlineData(0)]
        [InlineData(1)]
        public async Task SoapBodySizeLimitIsInclusive(int excess)
        {
            var request = new DefaultHttpContext().Request;
            var body = new string('x', Saml2Constants.RequestResponseMaxLength + excess);
            request.Method = "POST";
            request.Body = new MemoryStream(Encoding.UTF8.GetBytes(body));
            if (excess == 0)
            {
                var result = await request.ToGenericHttpRequestAsync(readBodyAsString: true, validate: true);
                Assert.Equal(body, result.Body);
                Assert.Equal("POST", result.Method);
            }
            else
            {
                await Assert.ThrowsAsync<Saml2RequestException>(() => request.ToGenericHttpRequestAsync(readBodyAsString: true, validate: true));
            }
        }

        [Fact]
        public async Task RedirectAndPostActionResultsReturnTheBoundLoginMessage()
        {
            var config = new Saml2Configuration { Issuer = "urn:test:sp", SingleSignOnDestination = new Uri("https://idp.example.test/login") };
            var login = new Saml2AuthnRequest(config);
            var redirect = new Saml2RedirectBinding().Bind(login);
            var url = Assert.IsType<RedirectResult>(redirect.ToActionResult()).Url;
            var request = new DefaultHttpContext().Request;
            request.Method = "GET";
            request.QueryString = new QueryString(new Uri(url).Query);
            var incoming = await request.ToGenericHttpRequestAsync();
            var read = incoming.Binding.ReadSamlRequest(incoming, new Saml2AuthnRequest(config));
            Assert.Equal(login.IdAsString, read.IdAsString);

            var post = new Saml2PostBinding().Bind(login);
            var form = Assert.IsType<ContentResult>(post.ToActionResult());
            Assert.Equal("text/html", form.ContentType);
            Assert.Contains("SAMLRequest", form.Content);
            Assert.Equal(post.PostContent, form.Content);
        }

        [Fact]
        public void SoapAndMetadataResultsPreserveXmlAndContentType()
        {
            var config = new Saml2Configuration { Issuer = "urn:test:sp" };
            var metadata = new Saml2Metadata(new EntityDescriptor(config)).CreateMetadata();
            var result = Assert.IsType<ContentResult>(metadata.ToActionResult());
            Assert.Equal("text/xml", result.ContentType);
            Assert.Equal(metadata.ToXml(), result.Content);

            var envelope = new Saml2SoapEnvelope().Bind(new Saml2ArtifactResponse(config, new Saml2LogoutResponse(config)));
            var soap = Assert.IsType<ContentResult>(envelope.ToActionResult());
            Assert.Equal("text/xml; charset=\"utf-8\"", soap.ContentType);
            Assert.Equal(envelope.SoapResponseXml, soap.Content);
        }
    }
}
