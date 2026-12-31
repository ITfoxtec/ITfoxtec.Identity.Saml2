using ITfoxtec.Identity.Saml2.Cryptography;
using ITfoxtec.Identity.Saml2.Schemas;
using System.Security.Cryptography;
using System.Security.Cryptography.Xml;
using System.Xml;

namespace ITfoxtec.Identity.Saml2.Tests.Cryptography;

public class Saml2EncryptedXmlTests
{
    private const string AssertionNamespace = "urn:oasis:names:tc:SAML:2.0:assertion";
    private const string CarriedKeyName = "_carriedKey";
    private const string EncryptedKeyRecipient = "https://sp.example.com";

    public static IEnumerable<object[]> SupportedEncryptionCombinations()
    {
        var dataEncryptionAlgorithms = new[]
        {
            Saml2EncryptionAlgorithms.XmlEncAES128Url,
            Saml2EncryptionAlgorithms.XmlEncAES192Url,
            Saml2EncryptionAlgorithms.XmlEncAES256Url,
            Saml2EncryptionAlgorithms.XmlEncAES128GCMUrl,
            Saml2EncryptionAlgorithms.XmlEncAES192GCMUrl,
            Saml2EncryptionAlgorithms.XmlEncAES256GCMUrl
        };
        var keyEncryptionAlgorithms = new[]
        {
            Saml2EncryptionAlgorithms.XmlEncRSA15Url,
            Saml2EncryptionAlgorithms.XmlEncRSAOAEPUrl,
            Saml2EncryptionAlgorithms.XmlEncRSAOAEP11Url
        };

        foreach (var dataEncryptionAlgorithm in dataEncryptionAlgorithms)
        {
            foreach (var keyEncryptionAlgorithm in keyEncryptionAlgorithms)
            {
                yield return new object[] { dataEncryptionAlgorithm, keyEncryptionAlgorithm };
            }
        }
    }

    [Fact]
    public void Saml2Configuration_DefaultsToBackwardCompatibleEncryptionAlgorithms()
    {
        var config = new Saml2Configuration();

        Assert.Equal(Saml2EncryptionAlgorithms.XmlEncAES256Url, config.EncryptionAlgorithm);
        Assert.Equal(Saml2EncryptionAlgorithms.XmlEncRSAOAEPUrl, config.KeyEncryptionAlgorithm);
        Assert.Equal(Saml2EncryptionAlgorithms.XmlEncRSA15Url, Assert.Single(config.DisallowedDecryptionAlgorithms));
    }

    [Fact]
    public void Saml2Configuration_ClearingTheListDoesNotChangeOtherConfigurations()
    {
        var config = new Saml2Configuration();
        var other = new Saml2Configuration();

        config.DisallowedDecryptionAlgorithms.Clear();

        Assert.Empty(config.DisallowedDecryptionAlgorithms);
        Assert.Equal(Saml2EncryptionAlgorithms.XmlEncRSA15Url, Assert.Single(other.DisallowedDecryptionAlgorithms));
    }

    [Fact]
    public void EncryptAassertion_UsesDefaultDataAndKeyEncryptionAlgorithms()
    {
        using var rsa = RSA.Create(2048);

        var encryptedData = EncryptAssertion(rsa);
        var namespaces = CreateNamespaceManager(encryptedData);

        Assert.Equal(Saml2EncryptionAlgorithms.XmlEncAES256Url, GetAlgorithm(encryptedData, "self::enc:EncryptedData/enc:EncryptionMethod", namespaces));
        Assert.Equal(Saml2EncryptionAlgorithms.XmlEncRSAOAEPUrl, GetAlgorithm(encryptedData, "descendant::enc:EncryptedKey/enc:EncryptionMethod", namespaces));
        Assert.Null(encryptedData.SelectSingleNode("descendant::enc:EncryptedKey/enc:EncryptionMethod/ds:DigestMethod", namespaces));
        Assert.Null(encryptedData.SelectSingleNode("descendant::enc:EncryptedKey/enc:EncryptionMethod/xenc11:MGF", namespaces));
    }

    [Fact]
    public void EncryptAassertion_WithRsaOaep11_AddsSha256DigestAndMgf()
    {
        using var rsa = RSA.Create(2048);

        var encryptedData = EncryptAssertion(
            rsa,
            Saml2EncryptionAlgorithms.XmlEncAES256Url,
            Saml2EncryptionAlgorithms.XmlEncRSAOAEP11Url);
        var namespaces = CreateNamespaceManager(encryptedData);

        Assert.Equal(Saml2EncryptionAlgorithms.XmlEncRSAOAEP11Url, GetAlgorithm(encryptedData, "descendant::enc:EncryptedKey/enc:EncryptionMethod", namespaces));
        Assert.Equal(Saml2SecurityAlgorithms.Sha256Digest, GetAlgorithm(encryptedData, "descendant::enc:EncryptedKey/enc:EncryptionMethod/ds:DigestMethod", namespaces));
        Assert.Equal(Saml2EncryptionAlgorithms.XmlEncMGF1SHA256Url, GetAlgorithm(encryptedData, "descendant::enc:EncryptedKey/enc:EncryptionMethod/xenc11:MGF", namespaces));
    }

    [Theory]
    [MemberData(nameof(SupportedEncryptionCombinations))]
    public void DecryptDocument_EmptyListAllowsAllSupportedCombinations(string encryptionAlgorithm, string keyEncryptionAlgorithm)
    {
        using var rsa = RSA.Create(2048);

        var encryptedData = EncryptAssertion(rsa, encryptionAlgorithm, keyEncryptionAlgorithm);
        var encryptedDocument = CreateEncryptedDocument(encryptedData);

        new Saml2EncryptedXml(encryptedDocument, rsa, Array.Empty<string>()).DecryptDocument();

        var assertion = encryptedDocument.DocumentElement?["Assertion", AssertionNamespace];
        Assert.NotNull(assertion);
        Assert.Equal("https://issuer.example.com", assertion!["Issuer", AssertionNamespace]?.InnerText);
        Assert.Equal("subject@example.com", assertion["Subject", AssertionNamespace]?["NameID", AssertionNamespace]?.InnerText);
    }

    [Fact]
    public void DecryptDocument_RejectsRsa15WithDefaultConfiguration()
    {
        using var rsa = RSA.Create(2048);
        var config = new Saml2Configuration();
        var data = EncryptAssertion(rsa, keyEncryptionAlgorithm: Saml2EncryptionAlgorithms.XmlEncRSA15Url);
        var encryptedXml = new Saml2EncryptedXml(CreateEncryptedDocument(data), rsa, config.DisallowedDecryptionAlgorithms);

        var exception = Assert.Throws<NotSupportedException>(() => encryptedXml.DecryptDocument());

        Assert.Contains(Saml2EncryptionAlgorithms.XmlEncRSA15Url, exception.Message);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void DecryptDocument_RejectsMissingOrEmptyKeyEncryptionAlgorithm(string? algorithm)
    {
        using var rsa = RSA.Create(2048);
        var data = EncryptAssertion(rsa);
        var method = (XmlElement)data.SelectSingleNode("descendant::enc:EncryptedKey/enc:EncryptionMethod", CreateNamespaceManager(data))!;
        if (algorithm == null)
        {
            method.ParentNode!.RemoveChild(method);
        }
        else
        {
            method.SetAttribute("Algorithm", algorithm);
        }

        var encryptedXml = new Saml2EncryptedXml(CreateEncryptedDocument(data), rsa, null);
        Assert.Throws<ArgumentNullException>("keyEncryptionAlgorithm", () => encryptedXml.DecryptDocument());
    }

    [Theory]
    [InlineData("urn:test:unknown-key-transport")]
    [InlineData(Saml2EncryptionAlgorithms.XmlEncAES256Url)]
    public void DecryptEncryptedKey_RejectsUnsupportedMethodsWithEmptyList(string algorithm)
    {
        using var rsa = RSA.Create(2048);
        var encryptedXml = new Saml2EncryptedXml(new XmlDocument(), rsa, Array.Empty<string>());
        var key = new EncryptedKey { EncryptionMethod = new EncryptionMethod(algorithm) };

        Assert.Throws<NotSupportedException>(() => encryptedXml.DecryptEncryptedKey(key));
    }

    [Theory]
    [InlineData(EncryptedXml.XmlEncDESUrl)]
    [InlineData(EncryptedXml.XmlEncTripleDESUrl)]
    public void Decryption_PreservesFrameworkDataAlgorithmsUnlessExplicitlyBlocked(string algorithm)
    {
        using var rsa = RSA.Create(2048);
        using SymmetricAlgorithm key = algorithm == EncryptedXml.XmlEncDESUrl ? DES.Create() : TripleDES.Create();
        var assertion = CreateAssertionDocument().DocumentElement!;
        var data = new EncryptedData
        {
            Type = EncryptedXml.XmlEncElementUrl,
            EncryptionMethod = new EncryptionMethod(algorithm),
            CipherData = new CipherData(new EncryptedXml().EncryptData(assertion, key, false))
        };
        data.KeyInfo.AddClause(new KeyInfoEncryptedKey(new EncryptedKey
        {
            EncryptionMethod = new EncryptionMethod(EncryptedXml.XmlEncRSAOAEPUrl),
            CipherData = new CipherData(EncryptedXml.EncryptKey(key.Key, rsa, true))
        }));
        var document = CreateEncryptedDocument(data.GetXml());
        var restricted = new Saml2EncryptedXml(document, rsa, new[] { algorithm });

        Assert.Throws<NotSupportedException>(() => restricted.DecryptDocument());
        Assert.Throws<NotSupportedException>(() => restricted.DecryptData(data, key));

        new Saml2EncryptedXml(document, rsa, null).DecryptDocument();
        Assert.Equal(assertion.OuterXml, document.DocumentElement!["Assertion", AssertionNamespace]!.OuterXml);
    }

    [Fact]
    public void DecryptDocument_RejectsUnknownDataAlgorithmWithEmptyList()
    {
        using var rsa = RSA.Create(2048);
        var encryptedData = EncryptAssertion(rsa);
        encryptedData["EncryptionMethod", EncryptedXml.XmlEncNamespaceUrl]!.SetAttribute("Algorithm", "urn:test:unknown-data-algorithm");
        var encryptedXml = new Saml2EncryptedXml(CreateEncryptedDocument(encryptedData), rsa, Array.Empty<string>());

        Assert.Throws<CryptographicException>(() => encryptedXml.DecryptDocument());
    }

    [Fact]
    public void DecryptDocument_RejectsUnsupportedRsaOaepMgfMethod()
    {
        using var rsa = RSA.Create(2048);

        var encryptedData = EncryptAssertion(
            rsa,
            Saml2EncryptionAlgorithms.XmlEncAES256Url,
            Saml2EncryptionAlgorithms.XmlEncRSAOAEP11Url);
        var namespaces = CreateNamespaceManager(encryptedData);
        var mgfElement = encryptedData.SelectSingleNode("descendant::enc:EncryptedKey/enc:EncryptionMethod/xenc11:MGF", namespaces) as XmlElement;
        Assert.NotNull(mgfElement);
        mgfElement!.SetAttribute("Algorithm", Saml2EncryptionAlgorithms.XmlEncMGF1SHA1Url);
        var encryptedDocument = CreateEncryptedDocument(encryptedData);

        var exception = Assert.Throws<NotSupportedException>(() => new Saml2EncryptedXml(encryptedDocument, rsa, null).DecryptDocument());

        Assert.Contains("Unsupported RSA-OAEP MGF method", exception.Message);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    public void DecryptDocument_UsesDecryptableEncryptedKeyWithCarriedKeyName(int decryptionRsaIndex)
    {
        using var rsa1 = RSA.Create(2048);
        using var rsa2 = RSA.Create(2048);
        var rsas = new[] { rsa1, rsa2 };

        var encryptedDocument = CreateCarriedKeyNameEncryptedDocument(rsas);

        new Saml2EncryptedXml(encryptedDocument, rsas[decryptionRsaIndex], []).DecryptDocument();

        AssertDecryptedAssertion(encryptedDocument);
    }

    [Fact]
    public void DecryptDocument_UsesDecryptableEncryptedKeyWithCarriedKeyNameWhenRecipientMatches()
    {
        using var rsa1 = RSA.Create(2048);
        using var rsa2 = RSA.Create(2048);

        var encryptedDocument = CreateCarriedKeyNameEncryptedDocument(rsa1, rsa2);

        // With a matching Recipient, EncryptedXml selects the first EncryptedKey, which is not encrypted for rsa2.
        new Saml2EncryptedXml(encryptedDocument, rsa2, []) 
        {
            Recipient = EncryptedKeyRecipient
        }.DecryptDocument();

        AssertDecryptedAssertion(encryptedDocument);
    }

    [Fact]
    public void DecryptDocument_RejectsCarriedKeyNameWithoutDecryptableEncryptedKey()
    {
        using var rsa1 = RSA.Create(2048);
        using var rsa2 = RSA.Create(2048);
        using var otherRsa = RSA.Create(2048);

        var encryptedDocument = CreateCarriedKeyNameEncryptedDocument(rsa1, rsa2);

        var exception = Assert.Throws<CryptographicException>(
            () => new Saml2EncryptedXml(encryptedDocument, otherRsa, []
        ).DecryptDocument());

        Assert.Contains("Unable to retrieve the decryption key", exception.Message);
    }

    [Fact]
    public void DecryptDocument_SkipsDisallowedEncryptedKeyWithCarriedKeyName()
    {
        using var rsa = RSA.Create(2048);
        var config = new Saml2Configuration();

        var encryptedDocument = CreateCarriedKeyNameEncryptedDocument(
            (rsa, Saml2EncryptionAlgorithms.XmlEncRSA15Url),
            (rsa, Saml2EncryptionAlgorithms.XmlEncRSAOAEPUrl)
        );

        new Saml2EncryptedXml(encryptedDocument, rsa, config.DisallowedDecryptionAlgorithms).DecryptDocument();

        AssertDecryptedAssertion(encryptedDocument);
    }

    [Fact]
    public void DecryptDocument_UsesEncryptedKeyFromRetrievalMethod()
    {
        using var rsa = RSA.Create(2048);

        var encryptedDocument = CreateRetrievalMethodEncryptedDocument(rsa);

        new Saml2EncryptedXml(encryptedDocument, rsa, []).DecryptDocument();

        AssertDecryptedAssertion(encryptedDocument);
    }

    [Theory]
    [InlineData(Saml2EncryptionAlgorithms.XmlEncAES128KeyWrapUrl)]
    [InlineData(Saml2EncryptionAlgorithms.XmlEncAES192KeyWrapUrl)]
    [InlineData(Saml2EncryptionAlgorithms.XmlEncAES256KeyWrapUrl)]
    public void EncryptAassertion_RejectsKeyWrapAlgorithmsAsDataEncryption(string encryptionAlgorithm)
    {
        using var rsa = RSA.Create(2048);

        var exception = Assert.Throws<NotSupportedException>(() => EncryptAssertion(rsa, encryptionAlgorithm));

        Assert.Contains("Unsupported data encryption algorithm", exception.Message);
    }

    [Theory]
    [InlineData(Saml2EncryptionAlgorithms.XmlEncAES128Url)]
    [InlineData(Saml2EncryptionAlgorithms.XmlEncAES256Url)]
    [InlineData(Saml2EncryptionAlgorithms.XmlEncAES256KeyWrapUrl)]
    public void EncryptAassertion_RejectsNonKeyTransportAlgorithmsAsKeyEncryption(string keyEncryptionAlgorithm)
    {
        using var rsa = RSA.Create(2048);

        var exception = Assert.Throws<NotSupportedException>(() =>
            EncryptAssertion(rsa, Saml2EncryptionAlgorithms.XmlEncAES256Url, keyEncryptionAlgorithm));

        Assert.Contains("Unsupported key encryption algorithm", exception.Message);
    }

    [Theory]
    [InlineData(Saml2EncryptionAlgorithms.XmlEncAES128Url)]
    [InlineData(Saml2EncryptionAlgorithms.XmlEncAES192Url)]
    [InlineData(Saml2EncryptionAlgorithms.XmlEncAES256Url)]
    [InlineData(Saml2EncryptionAlgorithms.XmlEncAES128GCMUrl)]
    [InlineData(Saml2EncryptionAlgorithms.XmlEncAES192GCMUrl)]
    [InlineData(Saml2EncryptionAlgorithms.XmlEncAES256GCMUrl)]
    public void EncryptAassertion_EmitsConfiguredDataEncryptionAlgorithm(string encryptionAlgorithm)
    {
        using var rsa = RSA.Create(2048);

        var encryptedData = EncryptAssertion(rsa, encryptionAlgorithm);
        var namespaces = CreateNamespaceManager(encryptedData);

        Assert.Equal(encryptionAlgorithm, GetAlgorithm(encryptedData, "self::enc:EncryptedData/enc:EncryptionMethod", namespaces));
    }

    [Theory]
    [InlineData(Saml2EncryptionAlgorithms.XmlEncRSA15Url)]
    [InlineData(Saml2EncryptionAlgorithms.XmlEncRSAOAEPUrl)]
    [InlineData(Saml2EncryptionAlgorithms.XmlEncRSAOAEP11Url)]
    public void EncryptAassertion_EmitsConfiguredKeyEncryptionAlgorithm(string keyEncryptionAlgorithm)
    {
        using var rsa = RSA.Create(2048);

        var encryptedData = EncryptAssertion(rsa, Saml2EncryptionAlgorithms.XmlEncAES256Url, keyEncryptionAlgorithm);
        var namespaces = CreateNamespaceManager(encryptedData);

        Assert.Equal(keyEncryptionAlgorithm, GetAlgorithm(encryptedData, "descendant::enc:EncryptedKey/enc:EncryptionMethod", namespaces));
    }

    private static XmlElement EncryptAssertion(
        RSA rsa,
        string encryptionAlgorithm = Saml2EncryptionAlgorithms.XmlEncAES256Url,
        string keyEncryptionAlgorithm = Saml2EncryptionAlgorithms.XmlEncRSAOAEPUrl)
    {
        var assertionDocument = CreateAssertionDocument();
        return new Saml2EncryptedXml(rsa).EncryptAassertion(assertionDocument.DocumentElement!, encryptionAlgorithm, keyEncryptionAlgorithm);
    }

    private static XmlDocument CreateAssertionDocument()
    {
        var assertionDocument = new XmlDocument
        {
            PreserveWhitespace = true
        };
        assertionDocument.LoadXml(
            """
            <saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_assertion">
              <saml:Issuer>https://issuer.example.com</saml:Issuer>
              <saml:Subject>
                <saml:NameID>subject@example.com</saml:NameID>
              </saml:Subject>
            </saml:Assertion>
            """);
        return assertionDocument;
    }

    private static XmlDocument CreateEncryptedDocument(XmlElement encryptedData)
    {
        var encryptedDocument = new XmlDocument
        {
            PreserveWhitespace = true
        };
        encryptedDocument.LoadXml("<Root />");
        encryptedDocument.DocumentElement!.AppendChild(encryptedDocument.ImportNode(encryptedData, true));
        return encryptedDocument;
    }

    private static XmlDocument CreateCarriedKeyNameEncryptedDocument(params RSA[] rsas)
    {
        return CreateCarriedKeyNameEncryptedDocument(rsas.Select(rsa => (rsa, Saml2EncryptionAlgorithms.XmlEncRSAOAEPUrl)).ToArray());
    }

    private static XmlDocument CreateCarriedKeyNameEncryptedDocument(params (RSA Rsa, string KeyEncryptionAlgorithm)[] keys)
    {
        using var aes = Aes.Create();
        var encryptedKeys = keys.Select((key, index) => CreateEncryptedKeyXml($"_encryptedKey{index}", aes.Key, key.Rsa, key.KeyEncryptionAlgorithm, CarriedKeyName));
        return CreateKeyReferenceEncryptedDocument(aes, $"<ds:KeyName>{CarriedKeyName}</ds:KeyName>", encryptedKeys);
    }

    private static XmlDocument CreateRetrievalMethodEncryptedDocument(RSA rsa)
    {
        using var aes = Aes.Create();
        var encryptedKeys = new[] { CreateEncryptedKeyXml("_encryptedKey0", aes.Key, rsa, Saml2EncryptionAlgorithms.XmlEncRSAOAEPUrl, null) };
        return CreateKeyReferenceEncryptedDocument(aes, $"<ds:RetrievalMethod Type=\"{EncryptedXml.XmlEncEncryptedKeyUrl}\" URI=\"#_encryptedKey0\" />", encryptedKeys);
    }

    private static XmlDocument CreateKeyReferenceEncryptedDocument(SymmetricAlgorithm aes, string keyReferenceXml, IEnumerable<string> encryptedKeyXmls)
    {
        var assertionDocument = CreateAssertionDocument();
        var cipherValue = Convert.ToBase64String(new EncryptedXml().EncryptData(assertionDocument.DocumentElement!, aes, false));

        var encryptedDocument = new XmlDocument
        {
            PreserveWhitespace = true
        };
        encryptedDocument.LoadXml(
            $"""
            <Root>
              <xenc:EncryptedData xmlns:xenc="{EncryptedXml.XmlEncNamespaceUrl}" Type="{EncryptedXml.XmlEncElementUrl}">
                <xenc:EncryptionMethod Algorithm="{Saml2EncryptionAlgorithms.XmlEncAES256Url}" />
                <ds:KeyInfo xmlns:ds="{SignedXml.XmlDsigNamespaceUrl}">{keyReferenceXml}</ds:KeyInfo>
                <xenc:CipherData>
                  <xenc:CipherValue>{cipherValue}</xenc:CipherValue>
                </xenc:CipherData>
              </xenc:EncryptedData>
              {string.Concat(encryptedKeyXmls)}
            </Root>
            """);
        return encryptedDocument;
    }

    private static string CreateEncryptedKeyXml(string id, byte[] key, RSA rsa, string keyEncryptionAlgorithm, string? carriedKeyName)
    {
        var useOaep = keyEncryptionAlgorithm == Saml2EncryptionAlgorithms.XmlEncRSAOAEPUrl;
        var cipherValue = Convert.ToBase64String(EncryptedXml.EncryptKey(key, rsa, useOaep));
        var carriedKeyNameXml = carriedKeyName == null ? string.Empty : $"<xenc:CarriedKeyName>{carriedKeyName}</xenc:CarriedKeyName>";
        return
            $"""
            <xenc:EncryptedKey xmlns:xenc="{EncryptedXml.XmlEncNamespaceUrl}" Id="{id}" Recipient="{EncryptedKeyRecipient}">
              <xenc:EncryptionMethod Algorithm="{keyEncryptionAlgorithm}" />
              <xenc:CipherData>
                <xenc:CipherValue>{cipherValue}</xenc:CipherValue>
              </xenc:CipherData>
              {carriedKeyNameXml}
            </xenc:EncryptedKey>
            """;
    }

    private static void AssertDecryptedAssertion(XmlDocument decryptedDocument)
    {
        var assertion = decryptedDocument.DocumentElement?["Assertion", AssertionNamespace];
        Assert.NotNull(assertion);
        Assert.Equal("https://issuer.example.com", assertion!["Issuer", AssertionNamespace]?.InnerText);
        Assert.Equal("subject@example.com", assertion["Subject", AssertionNamespace]?["NameID", AssertionNamespace]?.InnerText);
    }

    private static XmlNamespaceManager CreateNamespaceManager(XmlElement element)
    {
        var namespaces = new XmlNamespaceManager(element.OwnerDocument.NameTable);
        namespaces.AddNamespace("enc", EncryptedXml.XmlEncNamespaceUrl);
        namespaces.AddNamespace("ds", SignedXml.XmlDsigNamespaceUrl);
        namespaces.AddNamespace("xenc11", "http://www.w3.org/2009/xmlenc11#");
        return namespaces;
    }

    private static string GetAlgorithm(XmlElement element, string xpath, XmlNamespaceManager namespaces)
    {
        var node = element.SelectSingleNode(xpath, namespaces) as XmlElement;
        Assert.NotNull(node);
        return node!.GetAttribute("Algorithm");
    }
}
