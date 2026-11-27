namespace Konscious.Security.Cryptography
{
    using System;

    /// <summary>
    /// A lane of Argon2 blocks: a view of part of the working memory.
    /// </summary>
    internal sealed class Argon2Lane
    {
        public Argon2Lane(Memory<ulong> memory, int blockCount)
        {
            _memory = memory.Slice(0, 128 * blockCount);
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

                return _memory.Slice(128 * index, 128);
            }
        }

        public int BlockCount { get; }

        private readonly Memory<ulong> _memory;
    }
}
