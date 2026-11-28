namespace Faithlife.Security.Cryptography
{
    using System.Buffers;

    /// <summary>
    /// Rents Argon2's working memory from <see cref="ArrayPool{T}.Shared"/>, so repeated hashes reuse the same
    /// large arrays instead of allocating new ones on the Large Object Heap.
    /// </summary>
    /// <remarks>
    /// Rented arrays may contain data from other callers; Argon2 overwrites every block before reading it.
    /// Argon2 clears the memory it used before returning an array to the pool.
    /// </remarks>
    internal sealed class ArrayPoolArgon2MemoryAllocator : IArgon2MemoryAllocator
    {
        public static readonly ArrayPoolArgon2MemoryAllocator Instance = new ArrayPoolArgon2MemoryAllocator();

        public ulong[] Rent(int minimumLength) => ArrayPool<ulong>.Shared.Rent(minimumLength);

        public void Return(ulong[] buffer) => ArrayPool<ulong>.Shared.Return(buffer);
    }
}
