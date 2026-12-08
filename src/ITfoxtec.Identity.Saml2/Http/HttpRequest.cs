using System.Collections.Specialized;
using System.IO;
using System.Linq;
using ITfoxtec.Identity.Saml2.Schemas;
using ITfoxtec.Identity.Saml2.Util;

namespace ITfoxtec.Identity.Saml2.Http
{
    public class HttpRequest
    {
        internal RawSaml2QueryString RedirectQuery { get; private set; }

        internal HttpRequest WithRedirectQuery(RawSaml2QueryString rawQuery)
        {
            // Pin the query for this virtual Read call without changing the caller's request.
            var copy = (HttpRequest)MemberwiseClone();
            copy.RedirectQuery = rawQuery;
            return copy;
        }

        /// <summary>
        /// Get or set the HTTP method.
        /// </summary>
        public string Method { get; set; }

        /// <summary>
        /// Get or set the SAML 2.0 redirect or POST binding.
        /// </summary>
        public Saml2Binding Binding { get; set; }

        /// <summary>
        /// Get or set the Raw Query string.
        /// </summary>
        public string QueryString { get; set; }

        /// <summary>Parses the raw query string and checks for the named SAML binding parameter.</summary>
        public bool HasSaml2QueryParameter(string name)
        {
            return new RawSaml2QueryString(QueryString, name).Contains(name);
        }

        /// <summary>
        /// Get or set the Query value collection.
        /// </summary>
        public NameValueCollection Query { get; set; }

        /// <summary>
        /// Get or set the request body as a Form value collection.
        /// </summary>
        public NameValueCollection Form { get; set; }

        /// <summary>Rejects multiple values for an exactly named SAML form field or a form containing both a SAML request and a response.</summary>
        public void ValidateSaml2FormParameters()
        {
            var names = Form?.AllKeys;
            if (names == null)
            {
                return;
            }

            if ((names.Contains(Saml2Constants.Message.SamlRequest) && names.Contains(Saml2Constants.Message.SamlResponse)) ||
                names.Any(name => name.IsBindingParameter() && Form.GetValues(name)?.Length > 1))
            {
                throw new InvalidDataException("Ambiguous SAML form fields.");
            }
        }

        /// <summary>
        /// Get or set the request body as a string.
        /// </summary>
        public string Body { get; set; }
    }
}
