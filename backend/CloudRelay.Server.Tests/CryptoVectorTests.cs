using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Xunit;

namespace CloudRelay.Server.Tests;

/// <summary>
/// Internal E2EE verification test verifying that test-vectors/crypto-v1.json matches
/// .NET HKDF-SHA256 + AES-256-GCM byte-for-byte across all appDomain vectors.
/// </summary>
public sealed class CryptoVectorTests
{
    private sealed record VectorFile(
        [property: JsonPropertyName("schemaVersion")] int SchemaVersion,
        [property: JsonPropertyName("vectors")] List<CryptoVector> Vectors);

    private sealed record CryptoVector(
        [property: JsonPropertyName("name")] string Name,
        [property: JsonPropertyName("appDomain")] string AppDomain,
        [property: JsonPropertyName("secretHex")] string SecretHex,
        [property: JsonPropertyName("secretB64u")] string SecretB64u,
        [property: JsonPropertyName("roomIdB64u")] string RoomIdB64u,
        [property: JsonPropertyName("sessionKeyHex")] string SessionKeyHex,
        [property: JsonPropertyName("ivHex")] string IvHex,
        [property: JsonPropertyName("ivB64")] string IvB64,
        [property: JsonPropertyName("plaintextUtf8")] string PlaintextUtf8,
        [property: JsonPropertyName("ctB64")] string CtB64);

    [Fact]
    public void SharedCryptoVectors_MatchDotNetHkdfAndAesGcmByteForByte()
    {
        var vectorPath = FindCryptoVectorFile();
        Assert.True(File.Exists(vectorPath), $"Expected test vector file at '{vectorPath}'.");

        var doc = JsonSerializer.Deserialize<VectorFile>(File.ReadAllText(vectorPath));
        Assert.NotNull(doc);
        Assert.Equal(1, doc.SchemaVersion);
        Assert.True(doc.Vectors.Count >= 2);

        var derivedRooms = new HashSet<string>(StringComparer.Ordinal);

        foreach (var v in doc.Vectors)
        {
            var ikm = Convert.FromHexString(v.SecretHex);
            Assert.Equal(v.SecretB64u, ToBase64Url(ikm));

            var salt = Encoding.UTF8.GetBytes(v.AppDomain);
            var roomBytes = HKDF.DeriveKey(HashAlgorithmName.SHA256, ikm, 32, salt, Encoding.UTF8.GetBytes("room-id"));
            var sessionKey = HKDF.DeriveKey(HashAlgorithmName.SHA256, ikm, 32, salt, Encoding.UTF8.GetBytes("e2ee-key"));

            var roomIdB64u = ToBase64Url(roomBytes);
            Assert.Equal(v.RoomIdB64u, roomIdB64u);
            Assert.Equal(v.SessionKeyHex, Convert.ToHexStringLower(sessionKey));
            Assert.True(derivedRooms.Add(roomIdB64u), "Distinct appDomain salts must produce distinct room IDs.");

            var iv = Convert.FromHexString(v.IvHex);
            Assert.Equal(v.IvB64, Convert.ToBase64String(iv));

            var plaintext = Encoding.UTF8.GetBytes(v.PlaintextUtf8);
            var aad = Encoding.UTF8.GetBytes(roomIdB64u);
            var ct = new byte[plaintext.Length];
            var tag = new byte[16];

            using (var gcm = new AesGcm(sessionKey, 16))
            {
                gcm.Encrypt(iv, plaintext, ct, tag, aad);
            }

            var combined = new byte[ct.Length + tag.Length];
            Buffer.BlockCopy(ct, 0, combined, 0, ct.Length);
            Buffer.BlockCopy(tag, 0, combined, ct.Length, tag.Length);
            Assert.Equal(v.CtB64, Convert.ToBase64String(combined));

            // Decrypt roundtrip & wrong-AAD tamper check
            var decrypted = new byte[ct.Length];
            using (var gcm = new AesGcm(sessionKey, 16))
            {
                gcm.Decrypt(iv, ct, tag, decrypted, aad);
                Assert.Equal(v.PlaintextUtf8, Encoding.UTF8.GetString(decrypted));

                var wrongAad = Encoding.UTF8.GetBytes("wrong-room-id");
                Assert.ThrowsAny<CryptographicException>(() => gcm.Decrypt(iv, ct, tag, new byte[ct.Length], wrongAad));
            }
        }
    }

    private static string ToBase64Url(byte[] bytes)
    {
        return Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }

    private static string FindCryptoVectorFile()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            var candidate = Path.Combine(dir.FullName, "test-vectors", "crypto-v1.json");
            if (File.Exists(candidate))
            {
                return candidate;
            }

            dir = dir.Parent;
        }

        throw new FileNotFoundException("Could not locate test-vectors/crypto-v1.json from test output directory.");
    }
}
