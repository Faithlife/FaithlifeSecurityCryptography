namespace Faithlife.Security.Cryptography.Test
{
    using System;
    using System.IO;
    using System.Text;
    using Xunit;

    public class HMACBlake2BApiTests
    {
        private static readonly byte[] s_message = Encoding.UTF8.GetBytes("The quick brown fox jumps over the lazy dog, repeatedly, until the input spans more than one 128-byte BLAKE2b block.");
        private static readonly byte[] s_key = Encoding.UTF8.GetBytes("secret key");

        [Fact]
        public void ChangingKeyAfterHashingAppliesToNextHash()
        {
            using var expected = new HMACBlake2B(s_key, 256);
            using var hmac = new HMACBlake2B(256);
            hmac.ComputeHash(s_message);

            hmac.Key = s_key;

            Assert.Equal(expected.ComputeHash(s_message), hmac.ComputeHash(s_message));
        }

        [Fact]
        public void ClearingKeyAfterHashingAppliesToNextHash()
        {
            using var expected = new HMACBlake2B(256);
            using var hmac = new HMACBlake2B(s_key, 256);
            hmac.ComputeHash(s_message);

            hmac.Key = Array.Empty<byte>();

            Assert.Equal(expected.ComputeHash(s_message), hmac.ComputeHash(s_message));
        }

        [Theory]
        [InlineData(65)]
        [InlineData(128)]
        [InlineData(129)]
        public void KeyPropertyRejectsKeysLongerThan64Bytes(int length)
        {
            using var hmac = new HMACBlake2B(256);
            Assert.Throws<ArgumentException>(() => hmac.Key = new byte[length]);
        }

        [Fact]
        public void KeyPropertyAccepts64ByteKey()
        {
            var key = new byte[64];
            using var expected = new HMACBlake2B(key, 256);
            using var hmac = new HMACBlake2B(256) { Key = key };
            Assert.Equal(expected.ComputeHash(s_message), hmac.ComputeHash(s_message));
        }

        [Fact]
        public void HashingAnEmptyStreamMatchesHashingAnEmptyArray()
        {
            using var expected = new HMACBlake2B(s_key, 256);
            using var hmac = new HMACBlake2B(s_key, 256);
            Assert.Equal(expected.ComputeHash(Array.Empty<byte>()), hmac.ComputeHash(Stream.Null));
        }

        [Fact]
        public void InstanceCanBeReusedWithComputeHash()
        {
            using var hmac = new HMACBlake2B(s_key, 256);
            var first = hmac.ComputeHash(s_message);
            Assert.Equal(first, hmac.ComputeHash(s_message));
        }

        [Fact]
        public void InstanceCanBeReusedWithTransformBlock()
        {
            using var expected = new HMACBlake2B(s_key, 256);
            var expectedHash = expected.ComputeHash(s_message);

            using var hmac = new HMACBlake2B(s_key, 256);
            for (var i = 0; i < 2; i++)
            {
                hmac.TransformBlock(s_message, 0, 100, null, 0);
                hmac.TransformFinalBlock(s_message, 100, s_message.Length - 100);
                Assert.Equal(expectedHash, hmac.Hash);
            }
        }

#if NET
        [Fact]
        public void TryComputeHashMatchesComputeHash()
        {
            using var expected = new HMACBlake2B(s_key, 256);
            using var hmac = new HMACBlake2B(s_key, 256);
            var destination = new byte[32];

            Assert.True(hmac.TryComputeHash(s_message, destination, out var bytesWritten));
            Assert.Equal(32, bytesWritten);
            Assert.Equal(expected.ComputeHash(s_message), destination);
        }

        [Fact]
        public void TryComputeHashReturnsFalseWhenDestinationIsTooSmall()
        {
            using var hmac = new HMACBlake2B(s_key, 256);
            Assert.False(hmac.TryComputeHash(s_message, new byte[31], out var bytesWritten));
            Assert.Equal(0, bytesWritten);
        }
#endif
    }
}
