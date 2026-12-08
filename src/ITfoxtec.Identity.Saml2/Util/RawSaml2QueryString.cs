using ITfoxtec.Identity.Saml2.Schemas;
using System.Collections.Generic;
using System.Net;

namespace ITfoxtec.Identity.Saml2.Util
{
    /// <summary>
    /// The redirect binding parameters of a raw query string, as the query string spells them.
    /// The signed query string and the decoded values are taken from the same pairs, so the message read is the message the signature covers.
    /// </summary>
    internal class RawSaml2QueryString
    {
        Dictionary<string, string> queryValues = new Dictionary<string, string>();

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

            if (queryString[0] != '?' || queryString.IndexOf('?', 1) >= 0)
            {
                throw new Saml2BindingException("Invalid HTTP Query String, it must start with '?' and contain no other '?'.");
            }

            foreach (var pair in queryString.Substring(1).Split('&'))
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

            return this;
        }

        private bool IsBindingParameter(string key)
        {
            return key == MessageName || key == Saml2Constants.Message.RelayState || key == Saml2Constants.Message.SigAlg || key == Saml2Constants.Message.Signature;
        }

        public bool Contains(string key)
        {
            return queryValues.ContainsKey(key);
        }

        /// <summary>
        /// The URL decoded value of the binding parameter, or null if the query string does not contain it.
        /// </summary>
        public string GetValue(string key)
        {
            return queryValues.TryGetValue(key, out var value) ? WebUtility.UrlDecode(value) : null;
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
