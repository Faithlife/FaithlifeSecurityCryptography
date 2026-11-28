namespace Faithlife.Security.Cryptography
{
    using System;
    using System.Threading.Tasks;
    using Xunit;

    /// <summary>
    /// Test vectors from RFC 9106, section 5 (Argon2 version 0x13).
    /// </summary>
    public class Argon2RfcTests
    {
        [Theory]
        [InlineData("d", "512b391b6f1162975371d30919734294f868e3be3984f3c1a13a4db9fabe4acb")]
        [InlineData("i", "c814d9d1dc7f37aa13f0d77f2494bda1c8de6b016dd388d29952a4c4672b6ce8")]
        [InlineData("id", "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659")]
        public void GetBytesMatchesRfc(string type, string expected)
        {
            using var argon2 = Create(type);
            Assert.Equal(expected, ToHex(argon2.GetBytes(32)));
        }

        [Theory]
        [InlineData("d", "512b391b6f1162975371d30919734294f868e3be3984f3c1a13a4db9fabe4acb")]
        [InlineData("i", "c814d9d1dc7f37aa13f0d77f2494bda1c8de6b016dd388d29952a4c4672b6ce8")]
        [InlineData("id", "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659")]
        public async Task GetBytesAsyncMatchesRfc(string type, string expected)
        {
            using var argon2 = Create(type);
#pragma warning disable CS0618 // GetBytesAsync is obsolete, but should keep working
            Assert.Equal(expected, ToHex(await argon2.GetBytesAsync(32)));
#pragma warning restore CS0618
        }

        [Theory]
        [InlineData("d", "512b391b6f1162975371d30919734294f868e3be3984f3c1a13a4db9fabe4acb")]
        [InlineData("i", "c814d9d1dc7f37aa13f0d77f2494bda1c8de6b016dd388d29952a4c4672b6ce8")]
        [InlineData("id", "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659")]
        public void MatchesRfcWhenAllocatorReturnsDirtyMemory(string type, string expected)
        {
            using var argon2 = Create(type);
            argon2.MemoryAllocator = new DirtyAllocator();
            Assert.Equal(expected, ToHex(argon2.GetBytes(32)));
        }

        private sealed class DirtyAllocator : IArgon2MemoryAllocator
        {
            public ulong[] Rent(int minimumLength)
            {
                var buffer = new ulong[minimumLength];
                for (var i = 0; i < buffer.Length; i++)
                    buffer[i] = 0xDEADBEEFDEADBEEFUL;
                return buffer;
            }

            public void Return(ulong[] buffer)
            {
            }
        }

        private static Argon2 Create(string type)
        {
            var password = Fill(32, 0x01);
            Argon2 argon2 = type switch
            {
                "d" => new Argon2d(password),
                "i" => new Argon2i(password),
                "id" => new Argon2id(password),
                _ => throw new ArgumentOutOfRangeException(nameof(type)),
            };
            argon2.Salt = Fill(16, 0x02);
            argon2.KnownSecret = Fill(8, 0x03);
            argon2.AssociatedData = Fill(12, 0x04);
            argon2.MemorySize = 32;
            argon2.Iterations = 3;
            argon2.DegreeOfParallelism = 4;
            return argon2;
        }

        private static byte[] Fill(int length, byte value)
        {
            var bytes = new byte[length];
            for (var i = 0; i < length; i++)
                bytes[i] = value;
            return bytes;
        }

        private static string ToHex(byte[] bytes)
        {
            const string digits = "0123456789abcdef";
            var chars = new char[bytes.Length * 2];
            for (var i = 0; i < bytes.Length; i++)
            {
                chars[i * 2] = digits[bytes[i] >> 4];
                chars[i * 2 + 1] = digits[bytes[i] & 0xF];
            }

            return new string(chars);
        }
    }
}
