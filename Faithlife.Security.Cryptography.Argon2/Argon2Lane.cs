namespace Konscious.Security.Cryptography
{
    using System;

    /// <summary>
    /// A lane of Argon2 blocks: a view of part of the working memory.
    /// </summary>
    internal sealed class Argon2Lane
    {
        public Argon2Lane(ulong[] memory, int offset, int blockCount)
        {
            if (offset < 0 || blockCount < 0 || (long)offset + 128L * blockCount > memory.Length)
                throw new ArgumentOutOfRangeException(nameof(blockCount));

            _memory = memory;
            _offset = offset;
            BlockCount = blockCount;
        }

        public Span<ulong> this[int index]
        {
            get
            {
                if ((uint)index >= (uint)BlockCount)
                {
                    throw new ArgumentOutOfRangeException(nameof(index));
                }

                return new Span<ulong>(_memory, _offset + 128 * index, 128);
            }
        }

        public int BlockCount { get; }

        private readonly ulong[] _memory;
        private readonly int _offset;
    }
}
