namespace Faithlife.Security.Cryptography.Test
{
    using System;
    using System.Collections.Generic;
    using System.IO;
    using System.Linq;
    using Xunit;

    /// <summary>
    /// Runs the official BLAKE2b known-answer tests from https://github.com/BLAKE2/BLAKE2/tree/master/testvectors
    /// (CC0 1.0). blake2b-kat.txt is copied unchanged; blake2b-unkeyed-kat.txt contains the unkeyed BLAKE2b
    /// entries from blake2-kat.json in the same format.
    /// </summary>
    public class Blake2bKnownAnswerTests
    {
        public static IEnumerable<object[]> Cases() =>
            from file in new[] { "blake2b-kat.txt", "blake2b-unkeyed-kat.txt" }
            from implementation in new[] { "Default", "Simd", "Normal", "Slow" }
            select new object[] { file, implementation };

        [Theory]
#pragma warning disable CA1825 // MemberData's params array is allocated by the compiler
        [MemberData(nameof(Cases))]
#pragma warning restore CA1825
        public void MatchesKnownAnswers(string file, string implementation)
        {
            var vectors = ReadVectors(file);
            Assert.Equal(256, vectors.Count);

            var failures = new List<string>();
            foreach (var (input, key, expected) in vectors)
            {
                using var hmac = Create(implementation, key, expected.Length * 8);
                var actual = hmac.ComputeHash(input);
                if (!actual.SequenceEqual(expected))
                    failures.Add($"input length {input.Length}, key length {key.Length}");
            }

            Assert.Empty(failures);
        }

        private static HMACBlake2B Create(string implementation, byte[] key, int hashSize) =>
            implementation switch
            {
                "Default" => new HMACBlake2B(key, hashSize),
                "Simd" => new HMACBlake2B(key, hashSize, () => new Blake2bSimd(hashSize / 8)),
                "Normal" => new HMACBlake2B(key, hashSize, () => new Blake2bNormal(hashSize / 8)),
                "Slow" => new HMACBlake2B(key, hashSize, () => new Blake2bSlow(hashSize / 8)),
                _ => throw new ArgumentOutOfRangeException(nameof(implementation)),
            };

        private static List<(byte[] Input, byte[] Key, byte[] Hash)> ReadVectors(string file)
        {
            var path = Path.Combine(AppContext.BaseDirectory, "TestVectors", file);
            var values = new Dictionary<string, byte[]>();
            var vectors = new List<(byte[], byte[], byte[])>();
            foreach (var line in File.ReadAllLines(path))
            {
                var parts = line.Split(new[] { ':' }, 2);
                if (parts.Length != 2)
                    continue;

                var name = parts[0];
                values[name] = FromHex(parts[1].Trim());
                if (name == "hash")
                {
                    vectors.Add((values["in"], values["key"], values["hash"]));
                    values.Clear();
                }
            }

            return vectors;
        }

        private static byte[] FromHex(string hex)
        {
            var bytes = new byte[hex.Length / 2];
            for (var i = 0; i < bytes.Length; i++)
                bytes[i] = Convert.ToByte(hex.Substring(i * 2, 2), 16);
            return bytes;
        }
    }
}
