namespace Konscious.Security.Cryptography
{
    using System;
    using System.Diagnostics.CodeAnalysis;
    using System.Numerics;
    using System.Security.Cryptography;

    /// <summary>
    /// An implementation of Blake2b HMAC per RFC-7693
    /// </summary>
    public class HMACBlake2B : HMAC
    {
        /// <summary>
        /// Construct an HMACBlake2B without a key
        /// </summary>
        /// <param name="hashSize">the hash size in bits</param>
        public HMACBlake2B(int hashSize)
        {
            HashName = "Konscious.Security.Cryptography.HMACBlake2B";

            if ((hashSize % 8) > 0)
            {
                throw new ArgumentException("Hash Size must be byte aligned", nameof(hashSize));
            }

            if (hashSize < 8 || hashSize > 512)
            {
                throw new ArgumentException("Hash Size must be between 8 and 512", nameof(hashSize));
            }

            _hashSize = hashSize;
            HashSizeValue = hashSize;
            _createImpl = CreateImplementation;
            Key = Array.Empty<byte>();
        }

        /// <summary>
        /// Construct an HMACBlake2B
        /// </summary>
        /// <param name="keyData">The key for the HMAC</param>
        /// <param name="hashSize">The hash size in bits</param>
        public HMACBlake2B(byte[]? keyData, int hashSize)
            : this(hashSize)
        {
            if (keyData == null)
            {
                keyData = Array.Empty<byte>();
            }

            if (keyData.Length > MaxKeySize)
            {
                throw new ArgumentException("Key needs to be between 0 and 64 bytes", nameof(keyData));
            }

            Key = keyData;
        }

        internal HMACBlake2B(byte[]? keyData, int hashSize, Func<Blake2bBase> baseCreator)
            : this(keyData, hashSize)
        {
            _createImpl = baseCreator;
        }

        /// <summary>
        /// Implementation of HashSize <seealso cref="System.Security.Cryptography.HashAlgorithm"/>
        /// </summary>
        /// <returns>The hash</returns>
        public override int HashSize
        {
            get
            {
                return (int)_hashSize;
            }
        }

        /// <summary>
        /// Overridden key to enforce size
        /// </summary>
        public override byte[] Key
        {
            get
            {
                return base.Key;
            }

            set
            {
                if (value is null)
                    throw new ArgumentNullException(nameof(value));
                if (value.Length > MaxKeySize)
                    throw new ArgumentException("Key needs to be between 0 and 64 bytes", nameof(value));

                base.Key = value;

                // the next hash must use the new key
                _implementation = null;
            }
        }

        /// <summary>
        /// Implementation of Initialize - initializes the HMAC buffer
        /// </summary>
        [MemberNotNull(nameof(_implementation))]
        public override void Initialize()
        {
            _implementation = _createImpl();
            _implementation.Initialize(Key);
        }

        /// <summary>
        /// Implementation of HashCore
        /// </summary>
        /// <param name="data">The data to hash</param>
        /// <param name="offset">The offset to start hashing from</param>
        /// <param name="size">The amount of data in the hash to consume</param>
        protected override void HashCore(byte[] data, int offset, int size)
        {
            if (_implementation == null)
                Initialize();

            _implementation.Update(data, offset, size);
        }

        /// <summary>
        /// Finish hashing and return the final hash
        /// </summary>
        /// <returns>The final hash from HashCore</returns>
        protected override byte[] HashFinal()
        {
            if (_implementation == null)
                Initialize();

            var result = _implementation.Final();

            // the next hash starts from a freshly keyed state
            _implementation = null;
            return result;
        }

#if NET
        /// <summary>
        /// Implementation of HashCore
        /// </summary>
        /// <param name="source">The data to hash</param>
        protected override void HashCore(ReadOnlySpan<byte> source)
        {
            if (_implementation == null)
                Initialize();

            _implementation.Update(source);
        }

        /// <summary>
        /// Finish hashing and write the final hash to <paramref name="destination"/>
        /// </summary>
        /// <param name="destination">The buffer to receive the hash</param>
        /// <param name="bytesWritten">The number of bytes written to <paramref name="destination"/></param>
        /// <returns><c>true</c> if <paramref name="destination"/> was large enough to receive the hash</returns>
        protected override bool TryHashFinal(Span<byte> destination, out int bytesWritten)
        {
            var hashBytes = _hashSize / 8;
            if (destination.Length < hashBytes)
            {
                bytesWritten = 0;
                return false;
            }

            var result = HashFinal();
            result.AsSpan().CopyTo(destination);
            Array.Clear(result, 0, result.Length);
            bytesWritten = hashBytes;
            return true;
        }
#endif

        /// <summary>
        /// Clears the hash state, which can contain the key and message data.
        /// </summary>
        /// <param name="disposing"><c>true</c> when called from <see cref="HashAlgorithm.Dispose()"/>.</param>
        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _implementation?.Clear();
                _implementation = null;
            }

            base.Dispose(disposing);
        }

        private Blake2bBase CreateImplementation()
        {
            if (Vector.IsHardwareAccelerated)
                return new Blake2bSimd(_hashSize / 8);

            return new Blake2bNormal(_hashSize / 8);
        }

        private const int MaxKeySize = 64;

        Blake2bBase? _implementation;
        private readonly int _hashSize;
        private readonly Func<Blake2bBase> _createImpl;
    }
}
