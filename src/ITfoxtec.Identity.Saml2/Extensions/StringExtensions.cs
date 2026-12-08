using System.IO;
using System.Xml;
using ITfoxtec.Identity.Saml2.Schemas;

namespace ITfoxtec.Identity.Saml2
{
    /// <summary>
    /// Extension methods for string
    /// </summary>
    public static class StringExtensions
    {
        /// <summary>
        /// Converts an string to an XmlDocument.
        /// </summary>
        public static XmlDocument ToXmlDocument(this string xml)
        {
            using (var stringReader = new StringReader(xml))
            using (var xmlReader = XmlReader.Create(stringReader, new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null }))
            {
                var xmlDocument = new XmlDocument();
                xmlDocument.XmlResolver = null;
                xmlDocument.PreserveWhitespace = true;
                xmlDocument.Load(xmlReader);
                return xmlDocument;
            }
        }

        internal static bool IsBindingParameter(this string name)
        {
            return name == Saml2Constants.Message.SamlRequest || name == Saml2Constants.Message.SamlResponse ||
                name == Saml2Constants.Message.SamlArt || name == Saml2Constants.Message.RelayState ||
                name == Saml2Constants.Message.SigAlg || name == Saml2Constants.Message.Signature;
        }
    }
}
