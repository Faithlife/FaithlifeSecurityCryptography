namespace Faithlife.Security.Cryptography
{
    using System;

    internal abstract class Blake2bBase
    {
        public Blake2bBase(int hashBytes)
        {
            _hashSize = (uint)hashBytes;
        }

        public int ByteSize
        {
            get
            {
                return (int)_hashSize;
            }
        }

        public void Initialize(byte[]? key)
        {
            if ((key?.Length ?? 0) > 64)
                throw new ArgumentException("Blake2 key size is too large. Max size is 64 bytes", nameof(key));
            
            Array.Copy(Blake2Constants.IV, _h, 8);
            _h[0] ^= 0x01010000UL ^ (((ulong)(key?.Length ?? 0)) << 8) ^ _hashSize;

            // start with the key
            if (key?.Length > 0)
            {
                Array.Copy(key, _b, key.Length);
                Update(_b, 0, _b.Length);
            }
        }

        public void Update(byte[] data, int offset, int size)
        {
            while (size > 0)
            {
                if (_c == 128)
                {
                    _t[0] += (ulong)_c;
                    if (_t[0] < (ulong)_c)
                        ++_t[1];

                    // we filled our buffer
                    this.Compress(false);
                    _c = 0;
                }
                
                int nextChunk = Math.Min(size, 128 - _c);

                // copy the next batch of data
                Array.Copy(data, offset, _b, _c, nextChunk);
                _c += nextChunk;
                offset += nextChunk;

                size -= nextChunk;
            }
        }

        public void Update(ReadOnlySpan<byte> data)
        {
            while (data.Length > 0)
            {
                if (_c == 128)
                {
                    _t[0] += (ulong)_c;
                    if (_t[0] < (ulong)_c)
                        ++_t[1];

                    // we filled our buffer
                    this.Compress(false);
                    _c = 0;
                }

                int nextChunk = Math.Min(data.Length, 128 - _c);

                // copy the next batch of data
                data.Slice(0, nextChunk).CopyTo(_b.AsSpan(_c));
                _c += nextChunk;
                data = data.Slice(nextChunk);
            }
        }

        public byte[] Final()
        {
            var result = new byte[_hashSize];
            Final(result);
            return result;
        }

        /// <summary>
        /// Writes the hash to the first <see cref="ByteSize"/> bytes of <paramref name="destination"/> and clears the state.
        /// </summary>
        public void Final(Span<byte> destination)
        {
            if (destination.Length < _hashSize)
                throw new ArgumentException($"Destination must be at least {_hashSize} bytes", nameof(destination));

            _t[0] += (ulong)_c;
            if (_t[0] < (ulong)_c)
                ++_t[1];

            while (_c < 128)
                _b[_c++] = 0;
            _c = 0;

            this.Compress(true);
            for (var i = 0; i < _hashSize; ++i)
            {
                destination[i] = (byte)((_h[i >> 3] >> (8 * (i & 7))) & 0xff);
            }

            Clear();
        }

        /// <summary>
        /// Clears the internal state, which can contain the key and message data.
        /// </summary>
        public void Clear()
        {
            Array.Clear(_h, 0, _h.Length);
            Array.Clear(_t, 0, _t.Length);
            Array.Clear(_b, 0, _b.Length);
            _c = 0;
        }

        public abstract void Compress(bool isFinal);

        protected ulong[] Hash
        {
            get
            {
                return _h;
            }
        }

        protected ulong TotalSegmentsLow
        {
            get
            {
                return _t[0];
            }
        }

        protected ulong TotalSegmentsHigh
        {
            get
            {
                return _t[1];
            }
        }

        protected byte[] DataBuffer
        {
            get
            {
                return _b;
            }
        }

        private readonly ulong[] _h = new ulong[8];
        private readonly ulong[] _t = new ulong[2];
        private readonly byte[] _b = new byte[128];
        private int _c;
        private readonly uint _hashSize;
    }
}