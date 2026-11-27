namespace Konscious.Security.Cryptography
{
    using System;
    using System.Buffers.Binary;
    using System.Linq;
    using System.Runtime.ExceptionServices;
    using System.Runtime.InteropServices;
    using System.Threading.Tasks;

    internal abstract class Argon2Core
    {
        public Argon2Core(int hashSize)
        {
            _tagLine = hashSize;
        }

        public int DegreeOfParallelism { get; set; }

        public int MemorySize { get; set; }

        public int Iterations { get; set; }

        public abstract int Type { get; }

        public byte[]? AssociatedData { get; set; }

        public byte[]? Salt { get; set; }

        public byte[]? Secret { get; set; }

        public IArgon2MemoryAllocator MemoryAllocator { get; set; } = DefaultArgon2MemoryAllocator.Instance;

        // private stuff starts here
        internal byte[] Hash(byte[] password)
        {
            var lanes = InitializeLanes(password);
            try
            {
                return FillAndFinalize(lanes);
            }
            finally
            {
                // Return the lane buffers to the allocator. This is a no-op for the default allocator (the GC
                // reclaims them); a pooling allocator recycles them so the next hash reuses the same memory.
                ReturnLanes(lanes);
            }
        }

        // Return every lane's working buffer to the allocator. Safe to call with a partially populated array
        // (unset entries are null) as long as no lane initialization work is still running.
        private static void ReturnLanes(Argon2Lane[] lanes)
        {
            foreach (var lane in lanes)
            {
                lane?.Dispose();
            }
        }

        // Runs the work items in parallel (using the calling thread as one of the workers) and waits for all of
        // them to finish. A single work item runs inline.
        private static void RunInParallel(int count, Action<int> action)
        {
            if (count == 1)
            {
                action(0);
                return;
            }

            try
            {
                Parallel.For(0, count, action);
            }
            catch (AggregateException ex) when (ex.InnerExceptions.Count == 1)
            {
                ExceptionDispatchInfo.Capture(ex.InnerExceptions[0]).Throw();
                throw;
            }
        }

        private byte[] FillAndFinalize(Argon2Lane[] lanes)
        {
            for (var pass = 0; pass < Iterations; ++pass)
            {
                for (var slice = 0; slice < 4; slice++)
                {
                    // the segments of a slice are independent; each slice is a synchronization point
                    var passClosure = pass;
                    var sliceClosure = slice;
                    RunInParallel(lanes.Length, lane => FillSegment(lanes, passClosure, sliceClosure, lane));
                }
            }

            return Finalize(lanes);
        }

        private void FillSegment(Argon2Lane[] lanes, int pass, int slice, int l)
        {
            // the first two blocks of each lane are filled by InitializeLanes
            var start = pass == 0 && slice == 0 ? 2 : 0;

            var lane = lanes[l];
            var segmentLength = lane.BlockCount / 4;
            var curOffset = slice * segmentLength + start;

            var prevLane = l;
            var prevOffset = curOffset - 1;
            if (curOffset == 0)
            {
                prevOffset = lane.BlockCount - 1;
            }

            var state = GenerateState(lanes, segmentLength, pass, l, slice);
            for (var c = start; c < segmentLength; ++c, curOffset++)
            {
                var pseudoRand = state.PseudoRand(c, prevLane, prevOffset);
                var refLane = (uint)(pseudoRand >> 32) % lanes.Length;

                if (pass == 0 && slice == 0)
                {
                    refLane = l;
                }

                var refIndex = IndexAlpha(l == refLane, (uint)pseudoRand, lane.BlockCount, segmentLength, pass, slice, c);
                var refBlock = lanes[refLane][refIndex].Span;
                var curBlock = lane[curOffset].Span;

                // Argon2 1.3: the first pass overwrites each block; later passes XOR into it
                Compress(curBlock, refBlock, lanes[prevLane][prevOffset].Span, withXor: pass != 0);
                prevOffset = curOffset;
            }
        }

        private static void XorLanes(Argon2Lane[] lanes)
        {
            var data = lanes[0][lanes[0].BlockCount - 1].Span;

            foreach (var lane in lanes.Skip(1))
            {
                var block = lane[lane.BlockCount - 1].Span;

                for (var b = 0; b < 128; ++b)
                {
                    if (!BitConverter.IsLittleEndian)
                    {
                        block[b] = (block[b] >> 56) ^
                            ((block[b] >> 40) & 0xff00UL) ^
                            ((block[b] >> 24) & 0xff0000UL) ^
                            ((block[b] >> 8) & 0xff000000UL) ^
                            ((block[b] << 8) & 0xff00000000UL) ^
                            ((block[b] << 24) & 0xff0000000000UL) ^
                            ((block[b] << 40) & 0xff000000000000UL) ^
                            ((block[b] << 56) & 0xff00000000000000UL);
                    }

                    data[b] ^= block[b];
                }
            }
        }

        private byte[] Finalize(Argon2Lane[] lanes)
        {
            XorLanes(lanes);

            var finalBlock = MemoryMarshal.AsBytes(lanes[0][lanes[0].BlockCount - 1].Span);
            var result = new byte[_tagLine];
            ModifiedBlake2.HPrime(finalBlock, result);
            return result;
        }

        internal static void Compress(Span<ulong> dest, Span<ulong> refb, Span<ulong> prev, bool withXor)
        {
#if NET
            if (ModifiedBlake2Avx2.IsSupported)
            {
                ModifiedBlake2Avx2.Compress(dest, refb, prev, withXor);
                return;
            }
#endif
            CompressScalar(dest, refb, prev, withXor);
        }

        internal unsafe static void CompressScalar(Span<ulong> dest, Span<ulong> refb, Span<ulong> prev, bool withXor)
        {
            var tmpblock = stackalloc ulong[dest.Length];
            for (var n = 0; n < 128; ++n)
            {
                tmpblock[n] = refb[n] ^ prev[n];
                dest[n] = withXor ? dest[n] ^ tmpblock[n] : tmpblock[n];
            }

            for (var i = 0; i < 8; ++i)
                ModifiedBlake2.DoRoundColumns(tmpblock, i);
            for (var i = 0; i < 8; ++i)
                ModifiedBlake2.DoRoundRows(tmpblock, i);

            for (var n = 0; n < 128; ++n)
                dest[n] ^= tmpblock[n];
        }

        internal abstract IArgon2PseudoRands GenerateState(Argon2Lane[] lanes, int segmentLength, int pass, int lane, int slice);

        internal Argon2Lane[] InitializeLanes(byte[] password)
        {
            var blockHash = Initialize(password);
            try
            {
                return InitializeLanesFromHash(blockHash);
            }
            finally
            {
                // H0 lets an attacker check a password guess without doing the memory-hard work
                Array.Clear(blockHash, 0, blockHash.Length);
            }
        }

        private Argon2Lane[] InitializeLanesFromHash(byte[] blockHash)
        {
            var lanes = new Argon2Lane[DegreeOfParallelism];

            // adjust memory size if needed so that each segment has
            // an even size
            var segmentLength = MemorySize / (lanes.Length * 4);
            MemorySize = segmentLength * 4 * lanes.Length;
            var blocksPerLane = MemorySize / lanes.Length;

            if (blocksPerLane < 4)
            {
                throw new InvalidOperationException($"Memory should be enough to provide at least 4 blocks per {nameof(DegreeOfParallelism)}");
            }

            // Rent all lane buffers first. If renting one throws (e.g. OutOfMemoryException, or a bounded pooling
            // allocator that refuses further buffers), return the buffers already rented so the pool does not
            // leak them. No initialization work is running yet, so disposing here is safe.
            try
            {
                for (var i = 0; i < lanes.Length; ++i)
                {
                    lanes[i] = new Argon2Lane(blocksPerLane, MemoryAllocator ?? DefaultArgon2MemoryAllocator.Instance);
                }
            }
            catch
            {
                ReturnLanes(lanes);
                throw;
            }

            try
            {
                // fill the first two blocks of each lane
                RunInParallel(lanes.Length * 2, n =>
                {
                    var lane = n / 2;
                    var block = n % 2;

                    // B[lane][block] = H'^(1024)(H0 || LE32(block) || LE32(lane))
                    Span<byte> input = stackalloc byte[blockHash.Length + 8];
                    blockHash.AsSpan().CopyTo(input);
                    BinaryPrimitives.WriteInt32LittleEndian(input.Slice(blockHash.Length), block);
                    BinaryPrimitives.WriteInt32LittleEndian(input.Slice(blockHash.Length + 4), lane);

                    ModifiedBlake2.HPrime(input, MemoryMarshal.AsBytes(lanes[lane][block].Span));
                    input.Clear();
                });
            }
            catch
            {
                // RunInParallel returns only once every work item has finished, so no worker is still touching a
                // lane buffer here; returning them to the allocator is safe.
                ReturnLanes(lanes);
                throw;
            }

            return lanes;
        }

        internal byte[] Initialize(byte[] password)
        {
            // H0 = H^(64)(LE32(p) || LE32(T) || LE32(m) || LE32(t) || LE32(v) || LE32(y) || LE32(length(P)) || P ||
            //     LE32(length(S)) || S || LE32(length(K)) || K || LE32(length(X)) || X)
            var blake2 = Blake2bHash.Create(64);
            blake2.Initialize(null);

            UpdateLE32(blake2, DegreeOfParallelism);
            UpdateLE32(blake2, _tagLine);
            UpdateLE32(blake2, MemorySize);
            UpdateLE32(blake2, Iterations);
            UpdateLE32(blake2, 0x13);
            UpdateLE32(blake2, Type);
            UpdateLengthAndData(blake2, password);
            UpdateLengthAndData(blake2, Salt);
            UpdateLengthAndData(blake2, Secret);
            UpdateLengthAndData(blake2, AssociatedData);

            var blockhash = new byte[64];
            blake2.Final(blockhash);
            return blockhash;
        }

        private static void UpdateLE32(Blake2bBase blake2, int value)
        {
            Span<byte> bytes = stackalloc byte[4];
            BinaryPrimitives.WriteInt32LittleEndian(bytes, value);
            blake2.Update(bytes);
        }

        private static void UpdateLengthAndData(Blake2bBase blake2, byte[]? data)
        {
            UpdateLE32(blake2, data?.Length ?? 0);
            if (data is not null)
                blake2.Update(data);
        }

        private static int IndexAlpha(bool sameLane, uint pseudoRand, int laneLength, int segmentLength, int pass, int slice, int index)
        {
            uint refAreaSize;
            if (pass == 0)
            {
                if (slice == 0)
                    refAreaSize = (uint)index - 1;
                else if (sameLane)
                    refAreaSize = (uint)(slice * segmentLength) + (uint)index - 1;
                else
                    refAreaSize = (uint)(slice * segmentLength) - ((index == 0) ? 1U : 0);
            }
            else if (sameLane)
                refAreaSize = (uint)laneLength - (uint)segmentLength + (uint)index - 1;
            else
                refAreaSize = (uint)laneLength - (uint)segmentLength - ((index == 0) ? 1U : 0);

            ulong relativePos = pseudoRand;
            relativePos = relativePos * relativePos >> 32;
            relativePos = refAreaSize - 1 - (refAreaSize * relativePos >> 32);

            uint startPos = 0;
            if (pass != 0)
                startPos = (slice == 3) ? 0 : ((uint)slice + 1U) * (uint)segmentLength;

            return (int)(((ulong)startPos + relativePos) % (ulong)laneLength);
        }

#if DEBUG
        private static void DebugWrite(Span<ulong> data)
        {
            int offset = 0;
            while (offset < data.Length)
            {
                for (int i = 0; i < 8; i++, offset++)
                {
                    if (offset == data.Length)
                        break;

                    Console.Write("0x{0:x16} ", data[offset]);
                }
                Console.WriteLine();
            }
            Console.WriteLine();
            Console.WriteLine();
        }
#endif

        private readonly int _tagLine;
    }
}