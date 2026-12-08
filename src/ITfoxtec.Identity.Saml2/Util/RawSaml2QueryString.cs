using ITfoxtec.Identity.Saml2.Schemas;
using System.Collections.Generic;
using System.IO;
using System.Net;

namespace ITfoxtec.Identity.Saml2.Util
{
    /// <summary>Reads SAML binding parameters from a query string while preserving their original encoding.</summary>
    internal sealed class RawSaml2QueryString
    {
        private readonly Dictionary<string, string> queryValues = new Dictionary<string, string>(StringComparer.Ordinal);

        private static readonly HashSet<string> securityParameters = new HashSet<string>(StringComparer.Ordinal)
        {
            Saml2Constants.Message.SamlRequest,
            Saml2Constants.Message.SamlResponse,
            Saml2Constants.Message.SamlArt,
            Saml2Constants.Message.RelayState,
            Saml2Constants.Message.SigAlg,
            Saml2Constants.Message.Signature
        };

        /// <summary>Gets the name of the expected SAML message parameter.</summary>
        public string MessageName { get; }

        /// <summary>Parses the SAML parameters in an HTTP query string.</summary>
        /// <param name="queryString">The raw query string, including the leading question mark when present.</param>
        /// <param name="messageName">The name of the expected SAML message parameter.</param>
        public RawSaml2QueryString(string queryString, string messageName)
        {
            MessageName = messageName;
            if (string.IsNullOrEmpty(queryString))
            {
                return;
            }

            if (queryString[0] != '?')
            {
                return this;
            }

            foreach (var parameter in queryString.Substring(1).Split('&'))
            {
                var separator = parameter.IndexOf('=');
                var rawName = separator < 0 ? parameter : parameter.Substring(0, separator);
                if (!securityParameters.Contains(rawName))
                {
                    continue;
                }
                if (separator < 0 || queryValues.ContainsKey(rawName))
                {
                    throw new InvalidDataException("Invalid Query String.");
                }
                queryValues.Add(rawName, parameter.Substring(separator + 1));
            }

            if (queryValues.ContainsKey(Saml2Constants.Message.SamlRequest) && queryValues.ContainsKey(Saml2Constants.Message.SamlResponse))
            {
                var separatorIndex = pair.IndexOf('=');
                var key = separatorIndex < 0 ? pair : pair.Substring(0, separatorIndex);
                if (IsBindingParameter(key))
                {
                    if (queryValues.ContainsKey(key))
                    {
                        throw new Saml2BindingException($"HTTP Query String contains {key} more than once.");
                    }
                    queryValues.Add(key, separatorIndex < 0 ? string.Empty : pair.Substring(separatorIndex + 1));
                }
            }
        }

        /// <summary>Checks whether the query contains the named SAML parameter.</summary>
        public bool Contains(string key)
        {
            return queryValues.ContainsKey(key);
        }

        /// <summary>Returns the URL-decoded value of a SAML parameter, or null if the parameter is absent.</summary>
        public string GetDecodedValue(string key)
        {
            string value;
            return queryValues.TryGetValue(key, out value) ? WebUtility.UrlDecode(value) : null;
        }

        internal string SignedQueryString
        {
            get
            {
                return string.Join("&", GetSignedQueryString());
            }
        }

        private IEnumerable<string> GetSignedQueryString()
        {
            yield return string.Join("=", MessageName, queryValues[MessageName]);

            if (queryValues.ContainsKey(Saml2Constants.Message.RelayState))
            {
                yield return string.Join("=", Saml2Constants.Message.RelayState, queryValues[Saml2Constants.Message.RelayState]);
            }

            yield return string.Join("=", Saml2Constants.Message.SigAlg, queryValues[Saml2Constants.Message.SigAlg]);
        }

    }
}
