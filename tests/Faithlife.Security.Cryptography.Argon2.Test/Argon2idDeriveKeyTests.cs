namespace Faithlife.Security.Cryptography
{
    using System;
    using System.Buffers;
    using System.Linq;
    using System.Text;
    using Xunit;

    public class Argon2idDeriveKeyTests
    {
        [Fact]
        public void MatchesReferenceImplementation()
        {
            // from the test suite of https://github.com/P-H-C/phc-winner-argon2 (also confirmed with BouncyCastle)
            var key = Argon2id.DeriveKey(Encoding.UTF8.GetBytes("password"), Encoding.UTF8.GetBytes("somesalt"),
                iterations: 2, memorySize: 65536, degreeOfParallelism: 1, outputLength: 32);

            Assert.Equal("09-31-61-15-D5-CF-24-ED-5A-15-A3-1A-3B-A3-26-E5-CF-32-ED-C2-47-02-98-7C-02-B6-56-6F-61-91-3C-F7", BitConverter.ToString(key));
        }

        [Fact]
        public void IsCorrectWhenPooledMemoryIsDirty()
        {
            // put a dirty array of the size DeriveKey will rent (one 64 MiB lane) into the shared pool
            const int laneLength = 128 * 65536;
            var dirty = ArrayPool<ulong>.Shared.Rent(laneLength);
            for (var i = 0; i < dirty.Length; i++)
                dirty[i] = 0xDEADBEEFDEADBEEFUL;
            ArrayPool<ulong>.Shared.Return(dirty);

            var key = Argon2id.DeriveKey(Encoding.UTF8.GetBytes("password"), Encoding.UTF8.GetBytes("somesalt"),
                iterations: 2, memorySize: 65536, degreeOfParallelism: 1, outputLength: 32);
            Assert.Equal("09-31-61-15-D5-CF-24-ED-5A-15-A3-1A-3B-A3-26-E5-CF-32-ED-C2-47-02-98-7C-02-B6-56-6F-61-91-3C-F7", BitConverter.ToString(key));

            // the memory Argon2 used is cleared before it goes back to the pool
            var reused = ArrayPool<ulong>.Shared.Rent(laneLength);
            try
            {
                if (ReferenceEquals(reused, dirty))
                    Assert.All(reused.Take(laneLength), x => Assert.Equal(0UL, x));
            }
            finally
            {
                ArrayPool<ulong>.Shared.Return(reused);
            }
        }

        [Fact]
        public void MatchesInstanceApi()
        {
            var password = Encoding.UTF8.GetBytes("correct horse battery staple");
            var salt = Encoding.UTF8.GetBytes("0123456789abcdef");

            using var argon2 = new Argon2id(password)
            {
                Salt = salt,
                Iterations = 3,
                MemorySize = 256,
                DegreeOfParallelism = 4,
            };

            Assert.Equal(argon2.GetBytes(64), Argon2id.DeriveKey(password, salt, 3, 256, 4, 64));
        }

        [Fact]
        public void RejectsShortOutput()
        {
            var exception = Assert.Throws<ArgumentOutOfRangeException>(() =>
                Argon2id.DeriveKey(Encoding.UTF8.GetBytes("password"), Encoding.UTF8.GetBytes("somesalt"), 1, 64, 1, 3));
            Assert.Equal("outputLength", exception.ParamName);
        }

        [Fact]
        public void RejectsShortSalt()
        {
            Assert.Throws<InvalidOperationException>(() =>
                Argon2id.DeriveKey(Encoding.UTF8.GetBytes("password"), new byte[7], 1, 64, 1, 32));
        }

        [Fact]
        public void RejectsEmptyPassword()
        {
            Assert.Throws<ArgumentException>(() =>
                Argon2id.DeriveKey(ReadOnlySpan<byte>.Empty, Encoding.UTF8.GetBytes("somesalt"), 1, 64, 1, 32));
        }
    }
}
