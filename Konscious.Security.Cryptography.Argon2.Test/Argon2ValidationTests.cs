namespace Konscious.Security.Cryptography
{
    using System;
    using System.Text;
    using Xunit;

    /// <summary>
    /// Parameter limits from RFC 9106, section 3.1, plus the limits of this implementation.
    /// </summary>
    public class Argon2ValidationTests
    {
        [Theory]
        [InlineData(-1)]
        [InlineData(0)]
        [InlineData(3)]
        public void TagShorterThan4BytesIsRejected(int length)
        {
            using var argon2 = Create();
            Assert.Throws<ArgumentOutOfRangeException>(() => argon2.GetBytes(length));
        }

        [Fact]
        public void TagLongerThan1024BytesIsNotSupported()
        {
            using var argon2 = Create();
            Assert.Throws<NotSupportedException>(() => argon2.GetBytes(1025));
        }

        [Theory]
        [InlineData(4)]
        [InlineData(1024)]
        public void TagLengthLimitsAreAccepted(int length)
        {
            using var argon2 = Create();
            Assert.Equal(length, argon2.GetBytes(length).Length);
        }

        [Theory]
        [InlineData(-1)]
        [InlineData(0)]
        [InlineData(7)]
        public void SaltShorterThan8BytesIsRejected(int length)
        {
            using var argon2 = Create();
            argon2.Salt = length < 0 ? null : new byte[length];
            Assert.Throws<InvalidOperationException>(() => argon2.GetBytes(32));
        }

        [Fact]
        public void EightByteSaltIsAccepted()
        {
            using var argon2 = Create();
            argon2.Salt = new byte[8];
            Assert.Equal(32, argon2.GetBytes(32).Length);
        }

        [Theory]
        [InlineData(1, 7)]
        [InlineData(4, 31)]
        public void LessThan8KiBPerLaneIsRejected(int lanes, int memorySize)
        {
            using var argon2 = Create();
            argon2.DegreeOfParallelism = lanes;
            argon2.MemorySize = memorySize;
            Assert.Throws<InvalidOperationException>(() => argon2.GetBytes(32));
        }

        [Theory]
        [InlineData(1, 8)]
        [InlineData(4, 32)]
        public void EightKiBPerLaneIsAccepted(int lanes, int memorySize)
        {
            using var argon2 = Create();
            argon2.DegreeOfParallelism = lanes;
            argon2.MemorySize = memorySize;
            Assert.Equal(32, argon2.GetBytes(32).Length);
        }

        [Theory]
        [InlineData(0)]
        [InlineData(1 << 24)]
        public void DegreeOfParallelismOutOfRangeIsRejected(int lanes)
        {
            using var argon2 = Create();
            argon2.DegreeOfParallelism = lanes;
            argon2.MemorySize = int.MaxValue;
            Assert.Throws<InvalidOperationException>(() => argon2.GetBytes(32));
        }

        [Theory]
        [InlineData(1)]
        [InlineData(4)]
        public void SixteenGiBIsNotSupported(int lanes)
        {
            using var argon2 = Create();
            argon2.DegreeOfParallelism = lanes;
            argon2.MemorySize = 16 * 1024 * 1024;
            Assert.Throws<NotSupportedException>(() => argon2.GetBytes(32));
        }

        [Fact]
        public void ZeroIterationsIsRejected()
        {
            using var argon2 = Create();
            argon2.Iterations = 0;
            Assert.Throws<InvalidOperationException>(() => argon2.GetBytes(32));
        }

        private static Argon2id Create() =>
            new Argon2id(Encoding.UTF8.GetBytes("password"))
            {
                Salt = Encoding.UTF8.GetBytes("salt value"),
                Iterations = 1,
                MemorySize = 64,
                DegreeOfParallelism = 1,
            };
    }
}
