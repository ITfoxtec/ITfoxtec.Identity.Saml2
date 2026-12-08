#if NETFRAMEWORK
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
using System.Security.Cryptography.X509Certificates;

namespace ITfoxtec.Identity.Saml2.Tests.Cryptography
{
    internal static class TestCertificates
    {
        // CertificateRequest is unavailable on the minimum .NET Framework target.
        public static X509Certificate2 CreateRsa()
        {
            var random = new SecureRandom();
            var keys = new RsaKeyPairGenerator();
            keys.Init(new KeyGenerationParameters(random, 2048));
            var pair = keys.GenerateKeyPair();
            var name = new X509Name("CN=SAML compatibility test");
            var generator = new X509V3CertificateGenerator();
            generator.SetSerialNumber(new BigInteger(128, random).Add(BigInteger.One));
            generator.SetIssuerDN(name);
            generator.SetSubjectDN(name);
            generator.SetNotBefore(DateTime.UtcNow.AddDays(-1));
            generator.SetNotAfter(DateTime.UtcNow.AddDays(1));
            generator.SetPublicKey(pair.Public);
            var certificate = generator.Generate(new Asn1SignatureFactory("SHA256WITHRSA", pair.Private, random));

            var pfx = new Pkcs12StoreBuilder().Build();
            pfx.SetKeyEntry(Guid.NewGuid().ToString("N"), new AsymmetricKeyEntry(pair.Private), new[] { new X509CertificateEntry(certificate) });
            using var buffer = new MemoryStream();
            var password = Guid.NewGuid().ToString("N");
            pfx.Save(buffer, password.ToCharArray(), random);
            return new X509Certificate2(buffer.ToArray(), password);
        }
    }
}
#endif
