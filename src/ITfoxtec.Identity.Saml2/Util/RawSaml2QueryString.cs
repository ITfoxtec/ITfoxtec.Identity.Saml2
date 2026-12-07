using ITfoxtec.Identity.Saml2.Schemas;
using System;
using System.Collections.Generic;
using System.IO;
using System.Net;

namespace ITfoxtec.Identity.Saml2.Util
{
    internal class RawSaml2QueryString
    {
        private readonly Dictionary<string, string> queryValues = new Dictionary<string, string>(StringComparer.Ordinal);

        private static readonly string[] securityParameters =
        {
            Saml2Constants.Message.SamlRequest,
            Saml2Constants.Message.SamlResponse,
            Saml2Constants.Message.SamlArt,
            Saml2Constants.Message.RelayState,
            Saml2Constants.Message.SigAlg,
            Saml2Constants.Message.Signature
        };

        public string MessageName { get; private set; }

        public RawSaml2QueryString(string queryString, string messageName)
        {
            MessageName = messageName;
            Read(queryString);
        }

        private RawSaml2QueryString Read(string queryString)
        {
            if (string.IsNullOrEmpty(queryString))
            {
                return this;
            }

            if (queryString[0] != '?')
            {
                throw new InvalidDataException("Invalid Query String.");
            }

            foreach (var parameter in queryString.Substring(1).Split('&'))
            {
                if (parameter.Length == 0)
                {
                    continue;
                }

                var separator = parameter.IndexOf('=');
                var rawName = separator < 0 ? parameter : parameter.Substring(0, separator);
                foreach (var name in securityParameters)
                {
                    if (name.Equals(rawName, StringComparison.Ordinal))
                    {
                        if (separator < 0 || queryValues.ContainsKey(name))
                        {
                            throw new InvalidDataException("Invalid Query String.");
                        }

                        queryValues.Add(name, parameter.Substring(separator + 1));
                        break;
                    }
                }
            }

            if (queryValues.ContainsKey(Saml2Constants.Message.SamlRequest) && queryValues.ContainsKey(Saml2Constants.Message.SamlResponse))
            {
                throw new InvalidDataException("Invalid Query String.");
            }

            return this;
        }

        public bool Contains(string key)
        {
            return queryValues.ContainsKey(key);
        }

        public string GetDecodedValue(string key)
        {
            string value;
            return queryValues.TryGetValue(key, out value) ? WebUtility.UrlDecode(value) : null;
        }

        public string SignedQueryString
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
