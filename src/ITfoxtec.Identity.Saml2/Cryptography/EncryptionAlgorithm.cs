using ITfoxtec.Identity.Saml2.Schemas;
using System;

namespace ITfoxtec.Identity.Saml2.Cryptography
{
    public static class EncryptionAlgorithm
    {
        public static void ValidateAlgorithm(string encryptionAlgorithm)
        {
            ValidateDataEncryptionAlgorithm(encryptionAlgorithm);
        }

        public static void ValidateDataEncryptionAlgorithm(string encryptionAlgorithm)
        {
            if (string.IsNullOrWhiteSpace(encryptionAlgorithm)) throw new ArgumentNullException(nameof(encryptionAlgorithm));

            // --- Symmetric Block Encryption ---
            if (encryptionAlgorithm == Saml2EncryptionAlgorithms.XmlEncAES128Url ||
                encryptionAlgorithm == Saml2EncryptionAlgorithms.XmlEncAES192Url ||
                encryptionAlgorithm == Saml2EncryptionAlgorithms.XmlEncAES256Url ||
                encryptionAlgorithm == Saml2EncryptionAlgorithms.XmlEncAES128GCMUrl ||
                encryptionAlgorithm == Saml2EncryptionAlgorithms.XmlEncAES192GCMUrl ||
                encryptionAlgorithm == Saml2EncryptionAlgorithms.XmlEncAES256GCMUrl)
            {
                return;
            }

            throw new NotSupportedException($"Unsupported data encryption algorithm: {encryptionAlgorithm}");
        }

        public static void ValidateKeyEncryptionAlgorithm(string keyEncryptionAlgorithm)
        {
            if (string.IsNullOrWhiteSpace(keyEncryptionAlgorithm)) throw new ArgumentNullException(nameof(keyEncryptionAlgorithm));

            // --- Key Transport ---
            if (keyEncryptionAlgorithm == Saml2EncryptionAlgorithms.XmlEncRSA15Url ||
                keyEncryptionAlgorithm == Saml2EncryptionAlgorithms.XmlEncRSAOAEPUrl ||
                keyEncryptionAlgorithm == Saml2EncryptionAlgorithms.XmlEncRSAOAEP11Url)
            {
                return;
            }

            throw new NotSupportedException($"Unsupported key encryption algorithm: {keyEncryptionAlgorithm}");
        }
    }
}
