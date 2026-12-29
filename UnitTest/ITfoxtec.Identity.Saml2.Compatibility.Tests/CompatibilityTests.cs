using ITfoxtec.Identity.Saml2.Http;
using ITfoxtec.Identity.Saml2.Schemas;
using ITfoxtec.Identity.Saml2.Tests.Cryptography;
using System.Collections.Specialized;
using System.Reflection;
using System.Runtime.Versioning;
using System.Security.Claims;
using System.ServiceModel.Security;
using System.Text;
using Xunit.Abstractions;

namespace ITfoxtec.Identity.Saml2.Compatibility.Tests
{
    public class CompatibilityTests
    {
        private readonly ITestOutputHelper output;

        public CompatibilityTests(ITestOutputHelper output)
        {
            this.output = output;
        }

        [Fact]
        public void LoadsExpectedLibraryBuildsAndRuntime()
        {
            var tests = typeof(CompatibilityTests).Assembly;
            var target = tests.GetCustomAttributes<AssemblyMetadataAttribute>().Single(a => a.Key == "CompatibilityTarget").Value!;
            var hostFramework = new FrameworkName(tests.GetCustomAttribute<TargetFrameworkAttribute>()!.FrameworkName);
            var expected = target switch
            {
                "netstandard2.1" => ".NETStandard,Version=v2.1",
                "net462" => ".NETFramework,Version=v4.6.2",
                "net48" => ".NETFramework,Version=v4.8",
                _ => ".NETCoreApp,Version=v" + target.Substring(3)
            };
            Assert.Equal(target == "netstandard2.1" ? ".NETCoreApp,Version=v11.0" : expected, hostFramework.FullName);
            CheckLibrary(typeof(Saml2Configuration).Assembly, expected);
#if !TEST_NETSTANDARD_ASSET
            CheckLibrary(typeof(MvcCore.Saml2ResponseExtensions).Assembly, expected);
#endif
#if NETFRAMEWORK
            CheckLibrary(typeof(Mvc.Saml2ResponseExtensions).Assembly, expected);
            var release = Convert.ToInt32(Microsoft.Win32.Registry.GetValue(@"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full", "Release", null));
            output.WriteLine($"Installed .NET Framework release: {release}");
            var minimum = target == "net462" ? 394802 : 528040;
            Assert.True(release >= minimum);
            if (!string.IsNullOrEmpty(Environment.GetEnvironmentVariable("SAML_EXACT_FRAMEWORK")))
            {
                // The next in-place releases are .NET Framework 4.7 and 4.8.1 respectively.
                var next = target == "net462" ? 460798 : 533320;
                Assert.InRange(release, minimum, next - 1);
            }
#else
            output.WriteLine($"Runtime: {System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription}");
            Assert.Equal(hostFramework.Version.Major, Environment.Version.Major);
#endif
        }

        private void CheckLibrary(Assembly assembly, string expected)
        {
            var actual = assembly.GetCustomAttribute<TargetFrameworkAttribute>()!.FrameworkName;
            output.WriteLine($"{assembly.GetName().Name}: {actual}");
            Assert.Equal(expected, actual);
        }

        [Theory]
        [InlineData(null)]
        [InlineData(Saml2EncryptionAlgorithms.XmlEncAES256Url)]
        [InlineData(Saml2EncryptionAlgorithms.XmlEncAES256Url, Saml2EncryptionAlgorithms.XmlEncRSA15Url)]
#if !NETFRAMEWORK
        [InlineData(Saml2EncryptionAlgorithms.XmlEncAES256GCMUrl)]
#endif
        public void SignedPostLoginReturnsExpectedSubjectAndClaims(string? encryptionAlgorithm, string? keyEncryptionAlgorithm = null)
        {
            const string issuer = "https://idp.example.test";
            const string audience = "https://sp.example.test";
            const string subject = "user@example.test";
            using var signing = TestCertificates.CreateRsa();
            using var encryption = TestCertificates.CreateRsa();
            var idp = new Saml2Configuration
            {
                Issuer = issuer,
                SigningCertificate = signing,
                EncryptionCertificate = encryptionAlgorithm == null ? null : encryption,
                AuthnResponseSignType = Saml2AuthnResponseSignTypes.SignAssertionAndResponse
            };
            if (encryptionAlgorithm != null)
            {
                idp.EncryptionAlgorithm = encryptionAlgorithm;
            }
            if (keyEncryptionAlgorithm != null)
            {
                idp.KeyEncryptionAlgorithm = keyEncryptionAlgorithm;
            }
            var login = new Saml2AuthnResponse(idp)
            {
                Destination = new Uri(audience + "/acs"),
                ClaimsIdentity = new ClaimsIdentity(new[]
                {
                    new Claim(ClaimTypes.NameIdentifier, subject),
                    new Claim(ClaimTypes.Email, subject)
                })
            };
            login.CreateSecurityToken(audience);
            var xml = new Saml2PostBinding().Bind(login).XmlDocument;
            Assert.Equal(encryptionAlgorithm != null, xml.DocumentElement!["EncryptedAssertion", Saml2Constants.AssertionNamespaceX.NamespaceName] != null);
            var http = new HttpRequest
            {
                Method = "POST",
                Form = new NameValueCollection { ["SAMLResponse"] = Convert.ToBase64String(Encoding.UTF8.GetBytes(xml.OuterXml)) }
            };
            var sp = new Saml2Configuration { Issuer = audience, AllowedIssuer = issuer, CertificateValidationMode = X509CertificateValidationMode.None };
            sp.SignatureValidationCertificates.Add(signing);
            sp.AllowedAudienceUris.Add(audience);
            if (encryptionAlgorithm != null)
            {
                sp.DecryptionCertificates.Add(encryption);
            }
            if (keyEncryptionAlgorithm == Saml2EncryptionAlgorithms.XmlEncRSA15Url)
            {
                var blocked = new Saml2AuthnResponse(sp);
                var exception = Assert.Throws<AggregateException>(() => new Saml2PostBinding().Unbind(http, blocked));
                Assert.IsType<NotSupportedException>(Assert.Single(exception.InnerExceptions));
                Assert.Null(blocked.ClaimsIdentity);
                sp.DisallowedDecryptionAlgorithms.Remove(keyEncryptionAlgorithm);
            }
            var received = new Saml2AuthnResponse(sp);
            new Saml2PostBinding().Unbind(http, received);
            Assert.Equal(subject, received.NameId.Value);
            Assert.Equal(subject, received.ClaimsIdentity.FindFirst(ClaimTypes.Email)?.Value);
        }
    }
}
