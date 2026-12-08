using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Xml;
using ITfoxtec.Identity.Saml2.Schemas;
using ITfoxtec.Identity.Saml2.Http;
using System.Net;

namespace ITfoxtec.Identity.Saml2
{
    public class Saml2PostBinding : Saml2Binding
    {
        /// <summary>
        /// [Optional]
        /// Default EndCertOnly (Only the end certificate is included in the X.509 chain information).
        /// </summary>
        public X509IncludeOption CertificateIncludeOption { get; set; }

        /// <summary>
        /// HTTP post content.
        /// </summary>
        public string PostContent { get; set; }

        public Saml2PostBinding()
        {
            CertificateIncludeOption = X509IncludeOption.EndCertOnly;
        }

        protected override void BindInternal(Saml2Request saml2RequestResponse, string messageName)
        {
            BindInternal(saml2RequestResponse);

            if (saml2RequestResponse is Saml2AuthnResponse)
            {
                if (saml2RequestResponse.Config.AuthnResponseSignType != Saml2AuthnResponseSignTypes.SignResponse)
                {
                    (saml2RequestResponse as Saml2AuthnResponse).SignAuthnResponseAssertion(CertificateIncludeOption);
                }
                if (saml2RequestResponse.Config.EncryptionCertificate != null)
                {
                    (saml2RequestResponse as Saml2AuthnResponse).EncryptMessage();
                }
            }

            if ((!(saml2RequestResponse is Saml2AuthnRequest) || saml2RequestResponse.Config.SignAuthnRequest) && saml2RequestResponse.Config.SigningCertificate != null)
            {
                if (!(saml2RequestResponse is Saml2AuthnResponse && saml2RequestResponse.Config.AuthnResponseSignType == Saml2AuthnResponseSignTypes.SignAssertion))
                {
                    Cryptography.SignatureAlgorithm.ValidateAlgorithm(saml2RequestResponse.Config.SignatureAlgorithm);
                    Cryptography.XmlCanonicalizationMethod.ValidateCanonicalizationMethod(saml2RequestResponse.Config.XmlCanonicalizationMethod);
                    XmlDocument = XmlDocument.SignDocument(saml2RequestResponse.Config.SigningCertificate, saml2RequestResponse.Config.SignatureAlgorithm, saml2RequestResponse.Config.XmlCanonicalizationMethod, CertificateIncludeOption, saml2RequestResponse.IdAsString, saml2RequestResponse.Config.IncludeKeyInfoName);
                }
            }

            PostContent = string.Concat(HtmlPostPage(saml2RequestResponse.Destination, messageName));
        }

        private IEnumerable<string> HtmlPostPage(Uri destination, string messageName)
        {
            yield return string.Format(
@"<!DOCTYPE html>
<html lang=""en"">
<head>
    <meta charset=""utf-8"" />
    <meta name=""viewport"" content=""width=device-width, initial-scale=1.0"">
</head>
<body>
    <noscript>
        <p>
            <strong>Note:</strong> Since your browser does not support JavaScript, 
            you must press the Continue button once to proceed.
        </p>
    </noscript>
    <form action=""{0}"" method=""post"">
        <div>
", destination);

            yield return string.Format(
@"            <input type=""hidden"" name=""{0}"" value=""{1}""/>
", messageName, Convert.ToBase64String(Encoding.UTF8.GetBytes(XmlDocument.OuterXml)));

            if (!string.IsNullOrWhiteSpace(RelayState))
            {
                yield return string.Format(
@"            <input type=""hidden"" name=""{0}"" value=""{1}""/>
", Saml2Constants.Message.RelayState, WebUtility.HtmlEncode(RelayState));
            }

            yield return
@"        </div>
        <noscript>
            <div>
                <input type=""submit"" value=""Continue""/>
            </div>
        </noscript>
    </form>
</body>
<script>window.addEventListener(""DOMContentLoaded"", function() { document.forms[0].submit() })</script>
</html>";
        }

        protected override Saml2Request UnbindInternal(HttpRequest request, Saml2Request saml2RequestResponse, string messageName)
        {
            UnbindInternal(request, saml2RequestResponse);

            return Read(request, saml2RequestResponse, messageName, true, true);
        }

        protected override Saml2Request Read(HttpRequest request, Saml2Request saml2RequestResponse, string messageName, bool validate, bool detectReplayedTokens)
        {
            if (!"POST".Equals(request.Method, StringComparison.InvariantCultureIgnoreCase))
                throw new InvalidSaml2BindingException("Not POST binding (HTTP POST).");

            request.ValidateSaml2FormParameters();
            if (!request.Form.AllKeys.Contains(messageName))
                throw new Saml2BindingException("HTTP Form does not contain " + messageName);

            if (request.Form.AllKeys.Contains(Saml2Constants.Message.RelayState))
            {
                RelayState = request.Form[Saml2Constants.Message.RelayState];
            }

            saml2RequestResponse.Read(Encoding.UTF8.GetString(Convert.FromBase64String(request.Form[messageName])), validate, detectReplayedTokens);
            XmlDocument = saml2RequestResponse.XmlDocument;
            return saml2RequestResponse;
        }

        protected override bool IsRequestResponseInternal(HttpRequest request, string messageName)
        {
            request.ValidateSaml2FormParameters();
            return (request.Form?.AllKeys?.Contains(messageName)).GetValueOrDefault(false);
        }
    }
}
