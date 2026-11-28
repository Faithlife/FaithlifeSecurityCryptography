namespace Faithlife.Security.Cryptography
{
    using System;

    /// <summary>
    /// An implementation of Argon2 https://github.com/P-H-C/phc-winner-argon2
    /// </summary>
    public class Argon2id : Argon2
    {
        /// <summary>
        /// Create an Argon2 for encrypting the given password using Argon2id
        /// </summary>
        /// <param name="password"></param>
        public Argon2id(byte[] password)
            : base(password)
        {
        }

        private Argon2id(ReadOnlySpan<byte> password)
            : base(password)
        {
        }

        /// <summary>
        /// Derives a key from a password using Argon2id (RFC 9106).
        /// </summary>
        /// <param name="password">The password.</param>
        /// <param name="salt">The salt; at least 8 bytes, and RFC 9106 recommends 16 random bytes.</param>
        /// <param name="iterations">The number of passes over the memory.</param>
        /// <param name="memorySize">The amount of memory to use, in KiB; at least 8 * <paramref name="degreeOfParallelism"/>.</param>
        /// <param name="degreeOfParallelism">The number of lanes.</param>
        /// <param name="outputLength">The length of the derived key, in bytes; from 4 to 1024.</param>
        /// <returns>The derived key.</returns>
        /// <remarks>The working memory is rented from <see cref="System.Buffers.ArrayPool{T}.Shared"/> and cleared before it is returned.</remarks>
        public static byte[] DeriveKey(ReadOnlySpan<byte> password, ReadOnlySpan<byte> salt, int iterations, int memorySize, int degreeOfParallelism, int outputLength)
        {
            if (outputLength < 4)
                throw new ArgumentOutOfRangeException(nameof(outputLength), outputLength, "Argon2 requires an output length of at least 4 bytes");

            using var argon2 = new Argon2id(password)
            {
                Salt = salt.ToArray(),
                Iterations = iterations,
                MemorySize = memorySize,
                DegreeOfParallelism = degreeOfParallelism,
                MemoryAllocator = ArrayPoolArgon2MemoryAllocator.Instance,
            };
            return argon2.GetBytes(outputLength);
        }

        internal override Argon2Core BuildCore(int bc)
        {
            return new Argon2idCore(bc);
        }
    }
}
