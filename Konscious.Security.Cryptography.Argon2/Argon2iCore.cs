namespace Konscious.Security.Cryptography
{
    using System;

    /// <summary>
    /// The implementation of Argon2i for use in the crypto library
    /// </summary>
    internal class Argon2iCore : Argon2Core
    {
        private readonly static ulong[] _zeroBlock = new ulong[128];

        /// <summary>
        /// Generates the data-independent pseudo-random values 128 at a time (one address block), as they are used.
        /// </summary>
        internal sealed class PseudoRands : IArgon2PseudoRands
        {
            public PseudoRands(int pass, int lane, int slice, int memoryBlocks, int iterations, int type)
            {
                _input[0] = (ulong)pass;
                _input[1] = (ulong)lane;
                _input[2] = (ulong)slice;
                _input[3] = (ulong)memoryBlocks;
                _input[4] = (ulong)iterations;
                _input[5] = (ulong)type;
            }

            public ulong PseudoRand(int segment, int prevLane, int prevOffset)
            {
                var chunk = segment / 128;
                if (chunk != _chunk)
                {
                    // address block k uses counter k + 1: G(0, G(0, input))
                    _chunk = chunk;
                    _input[6] = (ulong)(chunk + 1);
                    Compress(_tmp, _input, _zeroBlock, withXor: false);
                    Compress(_addresses, _tmp, _zeroBlock, withXor: false);
                }

                return _addresses[segment % 128];
            }

            private readonly ulong[] _input = new ulong[128];
            private readonly ulong[] _tmp = new ulong[128];
            private readonly ulong[] _addresses = new ulong[128];
            private int _chunk = -1;
        }

        public Argon2iCore(int hashSize)
            : base(hashSize)
        {
        }

        public override int Type
        {
            get
            {
                return 1;
            }
        }

        internal override IArgon2PseudoRands GenerateState(Argon2Lane[] lanes, int segmentLength, int pass, int lane, int slice) =>
            new PseudoRands(pass, lane, slice, MemoryBlocks, Iterations, Type);
    }
}