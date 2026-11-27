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
        {
            if (password == null || password.Length == 0)
                throw new ArgumentException("Argon2 needs a password set", nameof(password));

            // copy the password so that the caller can clear their array; the copy is cleared by Dispose
            _password = (byte[])password.Clone();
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
        /// <remarks>The value is copied when it is set.</remarks>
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
        /// The number of 1kB memory blocks to use while proessing the hash
        /// </summary>
        public int MemorySize { get; set; }

        /// <summary>
        /// The number of lanes to use while processing the hash
        /// </summary>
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

            if (bc > 1024)
                throw new NotSupportedException("Current implementation of Argon2 only supports generating up to 1024 bytes");

            if (Iterations < 1)
                throw new InvalidOperationException("Cannot perform an Argon2 Hash with out at least 1 iteration");

            if (MemorySize < 4)
                throw new InvalidOperationException("Argon2 requires a minimum of 4kB of memory (MemorySize >= 4)");

            if (DegreeOfParallelism < 1)
                throw new InvalidOperationException("Argon2 requires at least 1 thread (DegreeOfParallelism)");
        }

        private readonly byte[] _password;
        private byte[]? _salt;
        private byte[]? _knownSecret;
        private byte[]? _associatedData;
        private bool _disposed;
    }
}
