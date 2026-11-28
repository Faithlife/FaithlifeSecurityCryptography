#if NET
namespace Faithlife.Security.Cryptography
{
    using System;
    using Xunit;

    public class ModifiedBlake2Avx512Tests
    {
        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public void MatchesScalarImplementation(bool withXor)
        {
            if (!ModifiedBlake2Avx512.IsSupported)
                return;

            var random = new Random(1234);
            for (var i = 0; i < 1000; i++)
            {
                var refBlock = RandomBlock(random);
                var prevBlock = RandomBlock(random);
                var expected = RandomBlock(random);
                var actual = (ulong[])expected.Clone();

                Argon2Core.CompressScalar(expected, refBlock, prevBlock, withXor);
                ModifiedBlake2Avx512.Compress(actual, refBlock, prevBlock, withXor);

                Assert.Equal(expected, actual);
            }
        }

        private static ulong[] RandomBlock(Random random)
        {
            var bytes = new byte[128 * 8];
            random.NextBytes(bytes);
            var block = new ulong[128];
            Buffer.BlockCopy(bytes, 0, block, 0, bytes.Length);
            return block;
        }
    }
}
#endif
