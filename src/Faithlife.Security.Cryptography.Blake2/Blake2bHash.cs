namespace Faithlife.Security.Cryptography
{
    using System;
    using System.Numerics;

    /// <summary>
    /// Creates BLAKE2b implementations and computes unkeyed hashes of any length from 1 to 64 bytes.
    /// </summary>
    /// <remarks>This file is also compiled into the Argon2 assembly.</remarks>
    internal static class Blake2bHash
    {
        public static Blake2bBase Create(int hashBytes)
        {
            if (Vector.IsHardwareAccelerated)
                return new Blake2bSimd(hashBytes);

            return new Blake2bNormal(hashBytes);
        }

        /// <summary>
        /// Computes the unkeyed BLAKE2b hash of <paramref name="source"/>; the hash size is the length of <paramref name="destination"/>.
        /// </summary>
        public static void Hash(ReadOnlySpan<byte> source, Span<byte> destination)
        {
            var blake2 = Create(destination.Length);
            blake2.Initialize(null);
            blake2.Update(source);
            blake2.Final(destination);
        }
    }
}
