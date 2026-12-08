using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace ITfoxtec.Identity.Saml2.Tests.Cryptography
{
    internal static class TestCertificates
    {
        public static X509Certificate2 CreateRsa()
        {
            using var key = RSA.Create(2048);
            var request = new CertificateRequest("CN=SAML unit test", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        }
    }
}
