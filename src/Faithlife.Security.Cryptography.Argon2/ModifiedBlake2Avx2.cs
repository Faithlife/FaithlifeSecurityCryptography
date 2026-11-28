#if NET
namespace Faithlife.Security.Cryptography
{
    using System;
    using System.Runtime.CompilerServices;
    using System.Runtime.InteropServices;
    using System.Runtime.Intrinsics;
    using System.Runtime.Intrinsics.X86;

    /// <summary>
    /// The Argon2 compression function G using AVX2; each round call computes two of the 16-word permutations in parallel.
    /// </summary>
    /// <remarks>The SIMD approach follows Neves and Aumasson, "Implementing BLAKE with AVX, AVX2, and XOP", https://eprint.iacr.org/2012/275.</remarks>
    internal static class ModifiedBlake2Avx2
    {
        public static bool IsSupported => Avx2.IsSupported;

        // Callers must pass blocks of at least 128 words; see Argon2Core.Compress.
        public static unsafe void Compress(Span<ulong> dest, ReadOnlySpan<ulong> refBlock, ReadOnlySpan<ulong> prevBlock, bool withXor)
        {
            Span<ulong> state = stackalloc ulong[128];
            Span<Vector256<ulong>> stateVectors = MemoryMarshal.Cast<ulong, Vector256<ulong>>(state);
            ref Vector256<ulong> refState = ref MemoryMarshal.GetReference(stateVectors);

            ref Vector256<ulong> refB = ref Unsafe.As<ulong, Vector256<ulong>>(ref MemoryMarshal.GetReference(refBlock));
            ref Vector256<ulong> refPrev = ref Unsafe.As<ulong, Vector256<ulong>>(ref MemoryMarshal.GetReference(prevBlock));
            ref Vector256<ulong> refDest = ref Unsafe.As<ulong, Vector256<ulong>>(ref MemoryMarshal.GetReference(dest));

            // The reference block is usually not in cache; request all 16 of its cache lines up front so that the
            // misses overlap instead of stalling each column round in turn.
            fixed (ulong* p = refBlock)
            {
                for (var line = 0; line < 128; line += 8)
                    Sse.Prefetch0(p + line);
            }

            // Each round's eight vectors are held in locals so that the round runs in registers. The column rounds
            // load R = ref ^ prev directly (and write R, or R ^ dest, to dest); the row rounds, which come last, XOR
            // their results straight into dest.
            for (int i = 0; i < 4; i++)
            {
                var o = 8 * i;
                var a0 = Load(ref refB, ref refPrev, ref refDest, o + 0, withXor);
                var b0 = Load(ref refB, ref refPrev, ref refDest, o + 1, withXor);
                var c0 = Load(ref refB, ref refPrev, ref refDest, o + 2, withXor);
                var d0 = Load(ref refB, ref refPrev, ref refDest, o + 3, withXor);
                var a1 = Load(ref refB, ref refPrev, ref refDest, o + 4, withXor);
                var b1 = Load(ref refB, ref refPrev, ref refDest, o + 5, withXor);
                var c1 = Load(ref refB, ref refPrev, ref refDest, o + 6, withXor);
                var d1 = Load(ref refB, ref refPrev, ref refDest, o + 7, withXor);
                Blake2Round1(ref a0, ref a1, ref b0, ref b1, ref c0, ref c1, ref d0, ref d1);
                ref var s = ref Unsafe.Add(ref refState, o);
                s = a0; Unsafe.Add(ref s, 1) = b0; Unsafe.Add(ref s, 2) = c0; Unsafe.Add(ref s, 3) = d0;
                Unsafe.Add(ref s, 4) = a1; Unsafe.Add(ref s, 5) = b1; Unsafe.Add(ref s, 6) = c1; Unsafe.Add(ref s, 7) = d1;
            }

            for (int i = 0; i < 4; i++)
            {
                ref var s = ref Unsafe.Add(ref refState, i);
                var a0 = s; var a1 = Unsafe.Add(ref s, 4); var b0 = Unsafe.Add(ref s, 8); var b1 = Unsafe.Add(ref s, 12);
                var c0 = Unsafe.Add(ref s, 16); var c1 = Unsafe.Add(ref s, 20); var d0 = Unsafe.Add(ref s, 24); var d1 = Unsafe.Add(ref s, 28);
                Blake2Round2(ref a0, ref a1, ref b0, ref b1, ref c0, ref c1, ref d0, ref d1);
                ref var d = ref Unsafe.Add(ref refDest, i);
                d = Avx2.Xor(d, a0);
                Unsafe.Add(ref d, 4) = Avx2.Xor(Unsafe.Add(ref d, 4), a1);
                Unsafe.Add(ref d, 8) = Avx2.Xor(Unsafe.Add(ref d, 8), b0);
                Unsafe.Add(ref d, 12) = Avx2.Xor(Unsafe.Add(ref d, 12), b1);
                Unsafe.Add(ref d, 16) = Avx2.Xor(Unsafe.Add(ref d, 16), c0);
                Unsafe.Add(ref d, 20) = Avx2.Xor(Unsafe.Add(ref d, 20), c1);
                Unsafe.Add(ref d, 24) = Avx2.Xor(Unsafe.Add(ref d, 24), d0);
                Unsafe.Add(ref d, 28) = Avx2.Xor(Unsafe.Add(ref d, 28), d1);
            }

            SecureMemory.Clear(state);
        }

        // Returns R[n] = ref[n] ^ prev[n] and writes R[n] (or R[n] ^ dest[n] on later passes) to dest[n].
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static Vector256<ulong> Load(ref Vector256<ulong> refB, ref Vector256<ulong> refPrev, ref Vector256<ulong> refDest, int n, bool withXor)
        {
            var r = Avx2.Xor(Unsafe.Add(ref refB, n), Unsafe.Add(ref refPrev, n));
            ref var d = ref Unsafe.Add(ref refDest, n);
            d = withXor ? Avx2.Xor(r, d) : r;
            return r;
        }

        // AVX-512VL has a native 64-bit rotate (vprorq); the JIT treats IsSupported as a constant, so each rotate
        // compiles to one form or the other.
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static Vector256<ulong> Rotr32(Vector256<ulong> x) =>
            Avx512F.VL.IsSupported ? Avx512F.VL.RotateRight(x, 32) : Avx2.Shuffle(x.AsUInt32(), 0b_10_11_00_01).AsUInt64();

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static Vector256<ulong> Rotr24(Vector256<ulong> x)
        {
            if (Avx512F.VL.IsSupported)
                return Avx512F.VL.RotateRight(x, 24);

            var r24 = Vector256.Create((byte)3, 4, 5, 6, 7, 0, 1, 2, 11, 12, 13, 14, 15, 8, 9, 10, 3, 4, 5, 6, 7, 0, 1, 2, 11, 12, 13, 14, 15, 8, 9, 10);
            return Avx2.Shuffle(x.AsByte(), r24).AsUInt64();
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static Vector256<ulong> Rotr16(Vector256<ulong> x)
        {
            if (Avx512F.VL.IsSupported)
                return Avx512F.VL.RotateRight(x, 16);

            var r16 = Vector256.Create((byte)2, 3, 4, 5, 6, 7, 0, 1, 10, 11, 12, 13, 14, 15, 8, 9, 2, 3, 4, 5, 6, 7, 0, 1, 10, 11, 12, 13, 14, 15, 8, 9);
            return Avx2.Shuffle(x.AsByte(), r16).AsUInt64();
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static Vector256<ulong> Rotr63(Vector256<ulong> x) =>
            Avx512F.VL.IsSupported ? Avx512F.VL.RotateRight(x, 63) : Avx2.Or(Avx2.ShiftLeftLogical(x, 1), Avx2.ShiftRightLogical(x, 63));

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static void G1(ref Vector256<ulong> a0, ref Vector256<ulong> a1, ref Vector256<ulong> b0, ref Vector256<ulong> b1, ref Vector256<ulong> c0, ref Vector256<ulong> c1, ref Vector256<ulong> d0, ref Vector256<ulong> d1)
        {
            var ml = Avx2.Multiply(a0.AsUInt32(), b0.AsUInt32());
            ml = Avx2.Add(ml, ml);
            a0 = Avx2.Add(a0, Avx2.Add(b0, ml));
            d0 = Rotr32(Avx2.Xor(d0, a0));

            ml = Avx2.Multiply(c0.AsUInt32(), d0.AsUInt32());
            ml = Avx2.Add(ml, ml);
            c0 = Avx2.Add(c0, Avx2.Add(d0, ml));
            b0 = Rotr24(Avx2.Xor(b0, c0));

            ml = Avx2.Multiply(a1.AsUInt32(), b1.AsUInt32());
            ml = Avx2.Add(ml, ml);
            a1 = Avx2.Add(a1, Avx2.Add(b1, ml));
            d1 = Rotr32(Avx2.Xor(d1, a1));

            ml = Avx2.Multiply(c1.AsUInt32(), d1.AsUInt32());
            ml = Avx2.Add(ml, ml);
            c1 = Avx2.Add(c1, Avx2.Add(d1, ml));
            b1 = Rotr24(Avx2.Xor(b1, c1));
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static void G2(ref Vector256<ulong> a0, ref Vector256<ulong> a1, ref Vector256<ulong> b0, ref Vector256<ulong> b1, ref Vector256<ulong> c0, ref Vector256<ulong> c1, ref Vector256<ulong> d0, ref Vector256<ulong> d1)
        {
            var ml = Avx2.Multiply(a0.AsUInt32(), b0.AsUInt32());
            ml = Avx2.Add(ml, ml);
            a0 = Avx2.Add(Avx2.Add(a0, b0), ml);
            d0 = Rotr16(Avx2.Xor(d0, a0));

            ml = Avx2.Multiply(c0.AsUInt32(), d0.AsUInt32());
            ml = Avx2.Add(ml, ml);
            c0 = Avx2.Add(Avx2.Add(c0, d0), ml);
            b0 = Rotr63(Avx2.Xor(b0, c0));

            ml = Avx2.Multiply(a1.AsUInt32(), b1.AsUInt32());
            ml = Avx2.Add(ml, ml);
            a1 = Avx2.Add(Avx2.Add(a1, b1), ml);
            d1 = Rotr16(Avx2.Xor(d1, a1));

            ml = Avx2.Multiply(c1.AsUInt32(), d1.AsUInt32());
            ml = Avx2.Add(ml, ml);
            c1 = Avx2.Add(Avx2.Add(c1, d1), ml);
            b1 = Rotr63(Avx2.Xor(b1, c1));
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static void Diagonalize1(ref Vector256<ulong> b0, ref Vector256<ulong> c0, ref Vector256<ulong> d0, ref Vector256<ulong> b1, ref Vector256<ulong> c1, ref Vector256<ulong> d1)
        {
            b0 = Avx2.Permute4x64(b0, 0b_00_11_10_01);
            c0 = Avx2.Permute4x64(c0, 0b_01_00_11_10);
            d0 = Avx2.Permute4x64(d0, 0b_10_01_00_11);

            b1 = Avx2.Permute4x64(b1, 0b_00_11_10_01);
            c1 = Avx2.Permute4x64(c1, 0b_01_00_11_10);
            d1 = Avx2.Permute4x64(d1, 0b_10_01_00_11);
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static void Diagonalize2(ref Vector256<ulong> b0, ref Vector256<ulong> b1, ref Vector256<ulong> c0, ref Vector256<ulong> c1, ref Vector256<ulong> d0, ref Vector256<ulong> d1)
        {
            var tmp1 = Avx2.Blend(b0.AsUInt32(), b1.AsUInt32(), 0xCC).AsUInt64();
            var tmp2 = Avx2.Blend(b0.AsUInt32(), b1.AsUInt32(), 0x33).AsUInt64();
            b1 = Avx2.Permute4x64(tmp1, 0b_10_11_00_01);
            b0 = Avx2.Permute4x64(tmp2, 0b_10_11_00_01);

            (c0, c1) = (c1, c0);

            tmp1 = Avx2.Blend(d0.AsUInt32(), d1.AsUInt32(), 0xCC).AsUInt64();
            tmp2 = Avx2.Blend(d0.AsUInt32(), d1.AsUInt32(), 0x33).AsUInt64();
            d0 = Avx2.Permute4x64(tmp1, 0b_10_11_00_01);
            d1 = Avx2.Permute4x64(tmp2, 0b_10_11_00_01);
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static void Undiagonalize1(ref Vector256<ulong> b0, ref Vector256<ulong> c0, ref Vector256<ulong> d0, ref Vector256<ulong> b1, ref Vector256<ulong> c1, ref Vector256<ulong> d1)
        {
            b0 = Avx2.Permute4x64(b0, 0b_10_01_00_11);
            c0 = Avx2.Permute4x64(c0, 0b_01_00_11_10);
            d0 = Avx2.Permute4x64(d0, 0b_00_11_10_01);

            b1 = Avx2.Permute4x64(b1, 0b_10_01_00_11);
            c1 = Avx2.Permute4x64(c1, 0b_01_00_11_10);
            d1 = Avx2.Permute4x64(d1, 0b_00_11_10_01);
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static void Undiagonalize2(ref Vector256<ulong> b0, ref Vector256<ulong> b1, ref Vector256<ulong> c0, ref Vector256<ulong> c1, ref Vector256<ulong> d0, ref Vector256<ulong> d1)
        {
            var tmp1 = Avx2.Blend(b0.AsUInt32(), b1.AsUInt32(), 0xCC).AsUInt64();
            var tmp2 = Avx2.Blend(b0.AsUInt32(), b1.AsUInt32(), 0x33).AsUInt64();
            b0 = Avx2.Permute4x64(tmp1, 0b_10_11_00_01);
            b1 = Avx2.Permute4x64(tmp2, 0b_10_11_00_01);

            (c0, c1) = (c1, c0);

            tmp1 = Avx2.Blend(d0.AsUInt32(), d1.AsUInt32(), 0x33).AsUInt64();
            tmp2 = Avx2.Blend(d0.AsUInt32(), d1.AsUInt32(), 0xCC).AsUInt64();
            d0 = Avx2.Permute4x64(tmp1, 0b_10_11_00_01);
            d1 = Avx2.Permute4x64(tmp2, 0b_10_11_00_01);
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static void Blake2Round1(ref Vector256<ulong> a0, ref Vector256<ulong> a1, ref Vector256<ulong> b0, ref Vector256<ulong> b1, ref Vector256<ulong> c0, ref Vector256<ulong> c1, ref Vector256<ulong> d0, ref Vector256<ulong> d1)
        {
            G1(ref a0, ref a1, ref b0, ref b1, ref c0, ref c1, ref d0, ref d1);
            G2(ref a0, ref a1, ref b0, ref b1, ref c0, ref c1, ref d0, ref d1);
            Diagonalize1(ref b0, ref c0, ref d0, ref b1, ref c1, ref d1);
            G1(ref a0, ref a1, ref b0, ref b1, ref c0, ref c1, ref d0, ref d1);
            G2(ref a0, ref a1, ref b0, ref b1, ref c0, ref c1, ref d0, ref d1);
            Undiagonalize1(ref b0, ref c0, ref d0, ref b1, ref c1, ref d1);
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static void Blake2Round2(ref Vector256<ulong> a0, ref Vector256<ulong> a1, ref Vector256<ulong> b0, ref Vector256<ulong> b1, ref Vector256<ulong> c0, ref Vector256<ulong> c1, ref Vector256<ulong> d0, ref Vector256<ulong> d1)
        {
            G1(ref a0, ref a1, ref b0, ref b1, ref c0, ref c1, ref d0, ref d1);
            G2(ref a0, ref a1, ref b0, ref b1, ref c0, ref c1, ref d0, ref d1);
            Diagonalize2(ref b0, ref b1, ref c0, ref c1, ref d0, ref d1);
            G1(ref a0, ref a1, ref b0, ref b1, ref c0, ref c1, ref d0, ref d1);
            G2(ref a0, ref a1, ref b0, ref b1, ref c0, ref c1, ref d0, ref d1);
            Undiagonalize2(ref b0, ref b1, ref c0, ref c1, ref d0, ref d1);
        }
    }
}
#endif
