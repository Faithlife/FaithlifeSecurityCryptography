using System.Diagnostics.CodeAnalysis;

namespace Konscious.Security.Cryptography
{
    using System;
    using System.Threading.Tasks;
    using System.Security.Cryptography;

    /// <summary>
    /// An implementation of Argon2 https://github.com/P-H-C/phc-winner-argon2
    /// </summary>
    [SuppressMessage("Microsoft.Performance", "CA1819")]  
    public abstract class Argon2 : DeriveBytes
    {
        /// <summary>
        /// Create an Argon2 for encrypting the given password
        /// </summary>
        /// <param name="password"></param>
        public Argon2(byte[] password)
            : this((password ?? throw new ArgumentException("Argon2 needs a password set", nameof(password))).AsSpan())
        {
        }

        private protected Argon2(ReadOnlySpan<byte> password)
        {
            if (password.Length == 0)
                throw new ArgumentException("Argon2 needs a password set", nameof(password));

            // copy the password so that the caller can clear theirs; the copy is cleared by Dispose
            _password = password.ToArray();
        }

        /// <summary>
        /// Implementation of Reset
        /// </summary>
        public override void Reset()
        {
        }

        /// <summary>
        /// Implementation of GetBytes
        /// </summary>
        /// <remarks>The lanes are processed in parallel; the calling thread does part of the work.</remarks>
        public override byte[] GetBytes(int bc)
        {
            ValidateParameters(bc);

            var n = BuildCore(bc);
            n.Salt = Salt;
            n.Secret = KnownSecret;
            n.AssociatedData = AssociatedData;
            n.Iterations = Iterations;
            n.MemorySize = MemorySize;
            n.DegreeOfParallelism = DegreeOfParallelism;
            n.MemoryAllocator = MemoryAllocator ?? DefaultArgon2MemoryAllocator.Instance;

            return n.Hash(_password);
        }

        /// <summary>
        /// Calls <see cref="GetBytes"/> and returns the result as a completed task.
        /// </summary>
        /// <remarks>Argon2 is CPU-bound and does no asynchronous work, so this method runs synchronously.</remarks>
        [Obsolete("Argon2 does no asynchronous work; use GetBytes instead.")]
        public Task<byte[]> GetBytesAsync(int bc) => Task.FromResult(GetBytes(bc));

        /// <summary>
        /// The password hashing salt
        /// </summary>
        /// <remarks>The salt must be at least 8 bytes; RFC 9106 recommends 16 random bytes. The value is copied when it is set.</remarks>
        public byte[]? Salt
        {
            get => _salt;
            set => _salt = (byte[]?)value?.Clone();
        }

        /// <summary>
        /// An optional secret to use while hashing the Password
        /// </summary>
        /// <remarks>The value is copied when it is set, and the copy is cleared by <see cref="DeriveBytes.Dispose()"/>.</remarks>
        public byte[]? KnownSecret
        {
            get => _knownSecret;
            set => _knownSecret = (byte[]?)value?.Clone();
        }

        /// <summary>
        /// Any extra associated data to use while hashing the password
        /// </summary>
        /// <remarks>The value is copied when it is set.</remarks>
        public byte[]? AssociatedData
        {
            get => _associatedData;
            set => _associatedData = (byte[]?)value?.Clone();
        }

        /// <summary>
        /// The number of iterations to apply to the password hash
        /// </summary>
        public int Iterations { get; set; }

        /// <summary>
        /// The number of 1 KiB memory blocks to use while processing the hash
        /// </summary>
        /// <remarks>Must be at least 8 * <see cref="DegreeOfParallelism"/>.</remarks>
        public int MemorySize { get; set; }

        /// <summary>
        /// The number of lanes to use while processing the hash
        /// </summary>
        /// <remarks>Must be between 1 and 2^24 - 1.</remarks>
        public int DegreeOfParallelism { get; set; }

        /// <summary>
        /// The allocator used for Argon2's large working buffers. Defaults to <see cref="DefaultArgon2MemoryAllocator"/>,
        /// which allocates a fresh array per hash (the original behavior). Assign a pooling allocator to reuse the
        /// buffers across hashes and reduce garbage-collector pressure in server workloads.
        /// See https://github.com/kmaragon/Konscious.Security.Cryptography/issues/35.
        /// </summary>
        public IArgon2MemoryAllocator MemoryAllocator { get; set; } = DefaultArgon2MemoryAllocator.Instance;

        internal abstract Argon2Core BuildCore(int bc);

        /// <summary>
        /// Clears the copies of the password and <see cref="KnownSecret"/> held by this instance.
        /// </summary>
        /// <param name="disposing"><c>true</c> when called from <see cref="DeriveBytes.Dispose()"/>.</param>
        protected override void Dispose(bool disposing)
        {
            if (disposing && !_disposed)
            {
                _disposed = true;
                ClearArray(_password);
                ClearArray(_knownSecret);
            }

            base.Dispose(disposing);
        }

        private static void ClearArray(byte[]? array)
        {
            if (array is not null)
                Array.Clear(array, 0, array.Length);
        }

        private void ValidateParameters(int bc)
        {
            if (_disposed)
                throw new ObjectDisposedException(GetType().Name);

            // limits from RFC 9106, section 3.1
            if (bc < MinTagLength)
                throw new ArgumentOutOfRangeException(nameof(bc), bc, $"Argon2 requires a tag length of at least {MinTagLength} bytes");

            if (bc > MaxTagLength)
                throw new NotSupportedException($"Current implementation of Argon2 only supports generating up to {MaxTagLength} bytes");

            if (Salt is null || Salt.Length < MinSaltLength)
                throw new InvalidOperationException($"Argon2 requires a Salt of at least {MinSaltLength} bytes");

            if (Iterations < 1)
                throw new InvalidOperationException("Cannot perform an Argon2 Hash with out at least 1 iteration");

            if (DegreeOfParallelism < 1)
                throw new InvalidOperationException("Argon2 requires at least 1 thread (DegreeOfParallelism)");

            if (DegreeOfParallelism > MaxDegreeOfParallelism)
                throw new InvalidOperationException($"Argon2 supports at most {MaxDegreeOfParallelism} lanes (DegreeOfParallelism)");

            if (MemorySize / 8 < DegreeOfParallelism)
                throw new InvalidOperationException("Argon2 requires at least 8 KiB of memory per lane (MemorySize >= 8 * DegreeOfParallelism)");

            if (MemorySize / DegreeOfParallelism > MaxBlocksPerLane)
                throw new NotSupportedException($"Current implementation of Argon2 supports at most {MaxBlocksPerLane} KiB of memory per lane (MemorySize / DegreeOfParallelism)");
        }

        private const int MinTagLength = 4;
        private const int MaxTagLength = 1024;
        private const int MinSaltLength = 8;
        private const int MaxDegreeOfParallelism = (1 << 24) - 1;

        // each lane is stored in a single ulong[] of 128 * blocks elements
        private const int MaxBlocksPerLane = int.MaxValue / 128;

        private readonly byte[] _password;
        private byte[]? _salt;
        private byte[]? _knownSecret;
        private byte[]? _associatedData;
        private bool _disposed;
    }
}
