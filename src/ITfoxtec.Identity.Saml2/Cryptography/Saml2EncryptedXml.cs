using ITfoxtec.Identity.Saml2.Schemas;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.Xml;
using System.Xml;

namespace ITfoxtec.Identity.Saml2.Cryptography
{
    public class Saml2EncryptedXml : EncryptedXml
    {
        private readonly IEnumerable<string> disallowedDecryptionAlgorithms;

        public RSA EncryptionPublicKey { get; set; }
        public RSA EncryptionPrivateKey { get; set; }

        private readonly XmlDocument document;

#if !NETFULL
        static Saml2EncryptedXml()
        {
            // Register AES-GCM wrapper on .NET Core targets where AES-GCM algorithm is available
            CryptoConfig.AddAlgorithm(typeof(AesGcmAlgorithm), AesGcmAlgorithm.AesGcm256Identifier);
            CryptoConfig.AddAlgorithm(typeof(AesGcmAlgorithm), AesGcmAlgorithm.AesGcm192Identifier);
            CryptoConfig.AddAlgorithm(typeof(AesGcmAlgorithm), AesGcmAlgorithm.AesGcm128Identifier);
        }
#endif

        public Saml2EncryptedXml(RSA encryptionPublicKey) : base()
        {
            EncryptionPublicKey = encryptionPublicKey;
        }

        /// <summary>
        /// Decrypts XML using the specified restrictions on data encryption and key transport.
        /// </summary>
        /// <param name="document">The XML document to decrypt.</param>
        /// <param name="encryptionPrivateKey">The RSA private key used to decrypt the data encryption key.</param>
        /// <param name="disallowedDecryptionAlgorithms">The algorithm URIs to reject during decryption. An empty or null list permits all supported algorithms.</param>
        public Saml2EncryptedXml(XmlDocument document, RSA encryptionPrivateKey, IEnumerable<string> disallowedDecryptionAlgorithms) : base(document)
        {
            if (document == null) throw new ArgumentNullException(nameof(document));
            if (encryptionPrivateKey == null) throw new ArgumentNullException(nameof(encryptionPrivateKey));
            
            EncryptionPrivateKey = encryptionPrivateKey;
            this.disallowedDecryptionAlgorithms = disallowedDecryptionAlgorithms;
            
            this.document = document;
        }

        public virtual XmlElement EncryptAassertion(XmlElement assertionElement, string encryptionMethod = Saml2EncryptionAlgorithms.XmlEncAES256Url, string keyEncryptionMethod = Saml2EncryptionAlgorithms.XmlEncRSAOAEPUrl)
        {
            EncryptionAlgorithm.ValidateDataEncryptionAlgorithm(encryptionMethod);
            EncryptionAlgorithm.ValidateKeyEncryptionAlgorithm(keyEncryptionMethod);

            using (var encryptionAlgorithm = CreateEncryptionAlgorithm(encryptionMethod))
            {
                var encryptedData = new EncryptedData
                {
                    Type = XmlEncElementUrl,
                    EncryptionMethod = new EncryptionMethod(encryptionMethod),
                    KeyInfo = new KeyInfo()
                };
                encryptedData.KeyInfo.AddClause(new KeyInfoEncryptedKey(new EncryptedKey
                {
                    EncryptionMethod = new EncryptionMethod(keyEncryptionMethod),
                    CipherData = new CipherData(EncryptKey(encryptionAlgorithm.Key, EncryptionPublicKey, keyEncryptionMethod))
                }));

                var encryptedXml = new EncryptedXml();
                encryptedData.CipherData.CipherValue = encryptedXml.EncryptData(assertionElement, encryptionAlgorithm, false);

                var encryptedDataXml = encryptedData.GetXml();
                AddKeyEncryptionMethodChildren(encryptedDataXml, keyEncryptionMethod);
                return encryptedDataXml;
            }
        }

        private static SymmetricAlgorithm CreateEncryptionAlgorithm(string encryptionMethod)
        {
#if !NETFULL
            if (IsAesGcmAlgorithm(encryptionMethod))
            {
                var aesGcmAlgorithm = new AesGcmAlgorithm
                {
                    KeySize = GetAesKeySize(encryptionMethod)
                };
                aesGcmAlgorithm.GenerateKey();
                aesGcmAlgorithm.GenerateIV();
                return aesGcmAlgorithm;
            }
#else
            if (IsAesGcmAlgorithm(encryptionMethod))
            {
                throw new NotSupportedException($"Unsupported encryption algorithm on .NET Framework: {encryptionMethod}");
            }
#endif

            var encryptionAlgorithm = Aes.Create();
            encryptionAlgorithm.KeySize = GetAesKeySize(encryptionMethod);
            return encryptionAlgorithm;
        }

        private static int GetAesKeySize(string encryptionMethod)
        {
            switch (encryptionMethod)
            {
                case Saml2EncryptionAlgorithms.XmlEncAES128Url:
                case Saml2EncryptionAlgorithms.XmlEncAES128GCMUrl:
                    return 128;
                case Saml2EncryptionAlgorithms.XmlEncAES192Url:
                case Saml2EncryptionAlgorithms.XmlEncAES192GCMUrl:
                    return 192;
                case Saml2EncryptionAlgorithms.XmlEncAES256Url:
                case Saml2EncryptionAlgorithms.XmlEncAES256GCMUrl:
                    return 256;
                default:
                    throw new NotSupportedException($"Unsupported encryption algorithm: {encryptionMethod}");
            }
        }

        private static byte[] EncryptKey(byte[] keyData, RSA rsa, string keyEncryptionMethod)
        {
            switch (keyEncryptionMethod)
            {
                case Saml2EncryptionAlgorithms.XmlEncRSA15Url:
                    return EncryptKey(keyData, rsa, false);
                case Saml2EncryptionAlgorithms.XmlEncRSAOAEPUrl:
                    return EncryptKey(keyData, rsa, true);
                case Saml2EncryptionAlgorithms.XmlEncRSAOAEP11Url:
                    return rsa.Encrypt(keyData, RSAEncryptionPadding.OaepSHA256);
                default:
                    throw new NotSupportedException($"Unsupported key encryption algorithm: {keyEncryptionMethod}");
            }
        }

        private static void AddKeyEncryptionMethodChildren(XmlElement encryptedDataXml, string keyEncryptionMethod)
        {
            if (keyEncryptionMethod != Saml2EncryptionAlgorithms.XmlEncRSAOAEP11Url)
            {
                return;
            }

            var nsm = new XmlNamespaceManager(encryptedDataXml.OwnerDocument.NameTable);
            nsm.AddNamespace("enc", XmlEncNamespaceUrl);
            var keyEncryptionMethodElement = encryptedDataXml.SelectSingleNode("descendant::enc:EncryptedKey/enc:EncryptionMethod", nsm) as XmlElement;
            if (keyEncryptionMethodElement == null)
            {
                return;
            }

            var digestMethodElement = encryptedDataXml.OwnerDocument.CreateElement("ds", "DigestMethod", SignedXml.XmlDsigNamespaceUrl);
            digestMethodElement.SetAttribute("Algorithm", Saml2SecurityAlgorithms.Sha256Digest);
            keyEncryptionMethodElement.AppendChild(digestMethodElement);

            var mgfElement = encryptedDataXml.OwnerDocument.CreateElement("xenc11", "MGF", "http://www.w3.org/2009/xmlenc11#");
            mgfElement.SetAttribute("Algorithm", Saml2EncryptionAlgorithms.XmlEncMGF1SHA256Url);
            keyEncryptionMethodElement.AppendChild(mgfElement);
        }

        private static bool IsAesGcmAlgorithm(string encryptionMethod)
        {
            return encryptionMethod == Saml2EncryptionAlgorithms.XmlEncAES128GCMUrl ||
                   encryptionMethod == Saml2EncryptionAlgorithms.XmlEncAES192GCMUrl ||
                   encryptionMethod == Saml2EncryptionAlgorithms.XmlEncAES256GCMUrl;
        }

        private void ValidateDecryptionAlgorithm(string algorithm)
        {
            if (disallowedDecryptionAlgorithms?.Contains(algorithm, StringComparer.Ordinal) == true)
            {
                throw new NotSupportedException($"Disallowed decryption algorithm: {algorithm}");
            }
        }

        /// <summary>
        /// Validates the data encryption algorithm and adds support for an EncryptedData that references its key by KeyName,
        /// with one EncryptedKey per recipient certificate carrying that name as CarriedKeyName (e.g. an IdP encrypting for both
        /// the current and the new certificate during a rollover). The base implementation only matches an EncryptedKey whose
        /// Recipient equals EncryptedXml.Recipient and always takes the first match. When the base implementation can't resolve
        /// the key, the first EncryptedKey with the CarriedKeyName that can be decrypted with the EncryptionPrivateKey is used.
        /// </summary>
        public override SymmetricAlgorithm GetDecryptionKey(EncryptedData encryptedData, string symmetricAlgorithmUri)
        {
            if (encryptedData == null) throw new ArgumentNullException(nameof(encryptedData));

            var algorithmUri = symmetricAlgorithmUri ?? encryptedData.EncryptionMethod?.KeyAlgorithm;
            ValidateDecryptionAlgorithm(algorithmUri);

            var keyName = GetKeyNameReference(encryptedData.KeyInfo);
            if (keyName == null || EncryptionPrivateKey == null || document == null)
            {
                return base.GetDecryptionKey(encryptedData, symmetricAlgorithmUri);
            }

            try
            {
                var symmetricAlgorithm = base.GetDecryptionKey(encryptedData, symmetricAlgorithmUri);
                if (symmetricAlgorithm != null)
                {
                    return symmetricAlgorithm;
                }
            }
            catch (Exception e) when (e is CryptographicException || e is NotSupportedException)
            {
                // The base implementation picked an EncryptedKey that isn't encrypted for the EncryptionPrivateKey,
                // or that uses a disallowed or unsupported key encryption algorithm.
            }

            var key = DecryptCarriedKey(keyName);
            if (key == null)
            {
                return null;
            }

            if (algorithmUri == null)
            {
                throw new CryptographicException("Missing encryption method on EncryptedData.");
            }
            var carriedSymmetricAlgorithm = CryptoConfig.CreateFromName(algorithmUri) as SymmetricAlgorithm;
            if (carriedSymmetricAlgorithm == null)
            {
                throw new CryptographicException($"Unsupported data encryption algorithm: {algorithmUri}");
            }
            carriedSymmetricAlgorithm.Key = key;
            return carriedSymmetricAlgorithm;
        }

        private static string GetKeyNameReference(KeyInfo keyInfo)
        {
            if (keyInfo == null)
            {
                return null;
            }

            foreach (var clause in keyInfo)
            {
                if (clause is KeyInfoName keyInfoName)
                {
                    return keyInfoName.Value;
                }
                if (clause is KeyInfoRetrievalMethod || clause is KeyInfoEncryptedKey)
                {
                    return null;
                }
            }
            return null;
        }

        private byte[] DecryptCarriedKey(string keyName)
        {
            var nsm = new XmlNamespaceManager(document.NameTable);
            nsm.AddNamespace("enc", XmlEncNamespaceUrl);
            var encryptedKeyElements = document.SelectNodes("//enc:EncryptedKey", nsm);
            if (encryptedKeyElements == null)
            {
                return null;
            }

            foreach (XmlNode encryptedKeyNode in encryptedKeyElements)
            {
                var encryptedKey = new EncryptedKey();
                encryptedKey.LoadXml((XmlElement)encryptedKeyNode);
                if (encryptedKey.CarriedKeyName != keyName)
                {
                    continue;
                }

                try
                {
                    return DecryptEncryptedKey(encryptedKey);
                }
                catch (Exception e) when (e is CryptographicException || e is NotSupportedException)
                {
                    // Not encrypted for the EncryptionPrivateKey, or a disallowed or unsupported key encryption algorithm,
                    // try the next EncryptedKey.
                }
            }
            return null;
        }
        
        public override byte[] GetDecryptionIV(EncryptedData encryptedData, string symmetricAlgorithmUri)
        {
            if (encryptedData is null)
            {
                throw new ArgumentNullException(nameof(encryptedData));
            }

            var algorithm = symmetricAlgorithmUri ?? encryptedData.EncryptionMethod?.KeyAlgorithm;
            ValidateDecryptionAlgorithm(algorithm);
#if !NETFULL
            if (IsAesGcmAlgorithm(algorithm))
            {
                int initBytesSize = 12;
                byte[] iv = new byte[initBytesSize];
                Buffer.BlockCopy(encryptedData.CipherData.CipherValue, 0, iv, 0, iv.Length);
                return iv;
            }
#endif

            return base.GetDecryptionIV(encryptedData, symmetricAlgorithmUri);
        }

        public override byte[] DecryptEncryptedKey(EncryptedKey encryptedKey)
        {
            if (encryptedKey == null) throw new ArgumentNullException(nameof(encryptedKey));

            var algorithm = encryptedKey.EncryptionMethod?.KeyAlgorithm;
            EncryptionAlgorithm.ValidateKeyEncryptionAlgorithm(algorithm);
            ValidateDecryptionAlgorithm(algorithm);
            if (algorithm == Saml2EncryptionAlgorithms.XmlEncRSAOAEP11Url)
            {
                return EncryptionPrivateKey.Decrypt(encryptedKey.CipherData.CipherValue, GetEncryptionPadding(encryptedKey));
            }
            else
            {
                return DecryptKey(encryptedKey.CipherData.CipherValue, EncryptionPrivateKey, algorithm == Saml2EncryptionAlgorithms.XmlEncRSAOAEPUrl);
            }
        }

        private static RSAEncryptionPadding GetEncryptionPadding(EncryptedKey encryptedKey)
        {
            var xmlElement = encryptedKey.GetXml();
            var nsm = new XmlNamespaceManager(xmlElement.OwnerDocument.NameTable);
            nsm.AddNamespace("enc", XmlEncNamespaceUrl);
            nsm.AddNamespace("ds", SignedXml.XmlDsigNamespaceUrl);
            nsm.AddNamespace("xenc11", "http://www.w3.org/2009/xmlenc11#");

            var digestMethodElement = xmlElement.SelectSingleNode("enc:EncryptionMethod/ds:DigestMethod", nsm) as XmlElement;
            var digestMethod = digestMethodElement?.GetAttribute("Algorithm") ?? Saml2SecurityAlgorithms.Sha256Digest;
            var mgfElement = xmlElement.SelectSingleNode("enc:EncryptionMethod/xenc11:MGF", nsm) as XmlElement;
            var mgfMethod = mgfElement?.GetAttribute("Algorithm");

            switch (digestMethod)
            {
                case Saml2SecurityAlgorithms.Sha1Digest:
                    ValidateMgfMethod(mgfMethod, Saml2EncryptionAlgorithms.XmlEncMGF1SHA1Url);
                    return RSAEncryptionPadding.OaepSHA1;
                case Saml2SecurityAlgorithms.Sha256Digest:
                    ValidateMgfMethod(mgfMethod, Saml2EncryptionAlgorithms.XmlEncMGF1SHA256Url);
                    return RSAEncryptionPadding.OaepSHA256;
                case Saml2SecurityAlgorithms.Sha384Digest:
                    ValidateMgfMethod(mgfMethod, Saml2EncryptionAlgorithms.XmlEncMGF1SHA384Url);
                    return RSAEncryptionPadding.OaepSHA384;
                case Saml2SecurityAlgorithms.Sha512Digest:
                    ValidateMgfMethod(mgfMethod, Saml2EncryptionAlgorithms.XmlEncMGF1SHA512Url);
                    return RSAEncryptionPadding.OaepSHA512;
                default:
                    throw new NotSupportedException($"Unsupported RSA-OAEP digest method: {digestMethod}");
            }
        }

        private static void ValidateMgfMethod(string mgfMethod, string expectedMgfMethod)
        {
            if (string.IsNullOrEmpty(mgfMethod) || mgfMethod == expectedMgfMethod)
            {
                return;
            }

            throw new NotSupportedException($"Unsupported RSA-OAEP MGF method: {mgfMethod}. Expected {expectedMgfMethod}.");
        }
    }
}
