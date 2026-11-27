namespace Konscious.Security.Cryptography
{
    using System;

    internal class Argon2Lane : IDisposable
    {
        public Argon2Lane(int blockCount, IArgon2MemoryAllocator allocator)
        {
            _allocator = allocator;
            var length = 128 * blockCount;

            // The rented memory need not be zeroed: the first pass overwrites every block before it is read.
            _rented = allocator.Rent(length);
            _memory = new Memory<ulong>(_rented, 0, length);
            BlockCount = blockCount;
        }

        public Memory<ulong> this[int index]
        {
            get
            {
                if (index < 0 || index >= BlockCount)
                {
                    throw new ArgumentOutOfRangeException(nameof(index));
                }

                return _memory.Slice(128*index, 128);
            }
        }

        public int BlockCount { get; }

        public void Dispose()
        {
            var rented = _rented;
            if (rented != null)
            {
                _rented = null;

                // Clear the working memory before handing it back, because it holds password-derived state.
                Array.Clear(rented, 0, 128 * BlockCount);
                _allocator.Return(rented);
            }
        }

        private readonly IArgon2MemoryAllocator _allocator;
        private ulong[]? _rented;
        private readonly Memory<ulong> _memory;
    }
}
