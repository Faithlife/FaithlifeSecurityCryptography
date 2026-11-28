#if NET
namespace Faithlife.Security.Cryptography
{
    using System;
    using System.Runtime.CompilerServices;
    using System.Runtime.InteropServices;
    using System.Runtime.Intrinsics;
    using System.Runtime.Intrinsics.X86;

    /// <summary>
    /// The Argon2 compression function G using 512-bit AVX-512 vectors; each round call computes four of the
    /// 16-word permutations in parallel.
    /// </summary>
    /// <remarks>
    /// The rounds are ported from the AVX-512 <c>fill_block</c> in src/opt.c and the round macros in
    /// src/blake2/blamka-round-opt.h of the Argon2 reference implementation (https://github.com/P-H-C/phc-winner-argon2),
    /// copyright 2015 Daniel Dinu, Dmitry Khovratovich, Jean-Philippe Aumasson, and Samuel Neves, used under the CC0 1.0 license.
    /// </remarks>
    internal static class ModifiedBlake2Avx512
    {
        // Vector512.IsHardwareAccelerated is false where the runtime prefers 256-bit vectors (for example, CPUs that
        // downclock for 512-bit instructions, or DOTNET_PreferredVectorBitWidth=256).
        public static bool IsSupported => Avx512F.IsSupported && Vector512.IsHardwareAccelerated;

        // Callers must pass blocks of at least 128 words; see Argon2Core.Compress.
        public static unsafe void Compress(Span<ulong> dest, ReadOnlySpan<ulong> refBlock, ReadOnlySpan<ulong> prevBlock, bool withXor)
        {
            Span<ulong> state = stackalloc ulong[128];
            ref Vector512<ulong> refState = ref MemoryMarshal.GetReference(MemoryMarshal.Cast<ulong, Vector512<ulong>>(state));

            ref Vector512<ulong> refB = ref Unsafe.As<ulong, Vector512<ulong>>(ref MemoryMarshal.GetReference(refBlock));
            ref Vector512<ulong> refPrev = ref Unsafe.As<ulong, Vector512<ulong>>(ref MemoryMarshal.GetReference(prevBlock));
            ref Vector512<ulong> refDest = ref Unsafe.As<ulong, Vector512<ulong>>(ref MemoryMarshal.GetReference(dest));

            // The reference block is usually not in cache; request all 16 of its cache lines up front.
            fixed (ulong* p = refBlock)
            {
                for (var line = 0; line < 128; line += 8)
                    Sse.Prefetch0(p + line);
            }

            // As in ModifiedBlake2Avx2, the first rounds load R = ref ^ prev (and write R, or R ^ dest, to dest), and
            // the last rounds XOR their results straight into dest.
            for (var i = 0; i < 2; i++)
            {
                var o = 8 * i;
                var v0 = Load(ref refB, ref refPrev, ref refDest, o + 0, withXor);
                var v1 = Load(ref refB, ref refPrev, ref refDest, o + 1, withXor);
                var v2 = Load(ref refB, ref refPrev, ref refDest, o + 2, withXor);
                var v3 = Load(ref refB, ref refPrev, ref refDest, o + 3, withXor);
                var v4 = Load(ref refB, ref refPrev, ref refDest, o + 4, withXor);
                var v5 = Load(ref refB, ref refPrev, ref refDest, o + 5, withXor);
                var v6 = Load(ref refB, ref refPrev, ref refDest, o + 6, withXor);
                var v7 = Load(ref refB, ref refPrev, ref refDest, o + 7, withXor);
                Blake2Round1(ref v0, ref v1, ref v2, ref v3, ref v4, ref v5, ref v6, ref v7);
                ref var s = ref Unsafe.Add(ref refState, o);
                s = v0; Unsafe.Add(ref s, 1) = v1; Unsafe.Add(ref s, 2) = v2; Unsafe.Add(ref s, 3) = v3;
                Unsafe.Add(ref s, 4) = v4; Unsafe.Add(ref s, 5) = v5; Unsafe.Add(ref s, 6) = v6; Unsafe.Add(ref s, 7) = v7;
            }

            for (var i = 0; i < 2; i++)
            {
                ref var s = ref Unsafe.Add(ref refState, i);
                var v0 = s; var v1 = Unsafe.Add(ref s, 2); var v2 = Unsafe.Add(ref s, 4); var v3 = Unsafe.Add(ref s, 6);
                var v4 = Unsafe.Add(ref s, 8); var v5 = Unsafe.Add(ref s, 10); var v6 = Unsafe.Add(ref s, 12); var v7 = Unsafe.Add(ref s, 14);
                Blake2Round2(ref v0, ref v1, ref v2, ref v3, ref v4, ref v5, ref v6, ref v7);
                ref var d = ref Unsafe.Add(ref refDest, i);
                d = Avx512F.Xor(d, v0);
                Unsafe.Add(ref d, 2) = Avx512F.Xor(Unsafe.Add(ref d, 2), v1);
                Unsafe.Add(ref d, 4) = Avx512F.Xor(Unsafe.Add(ref d, 4), v2);
                Unsafe.Add(ref d, 6) = Avx512F.Xor(Unsafe.Add(ref d, 6), v3);
                Unsafe.Add(ref d, 8) = Avx512F.Xor(Unsafe.Add(ref d, 8), v4);
                Unsafe.Add(ref d, 10) = Avx512F.Xor(Unsafe.Add(ref d, 10), v5);
                Unsafe.Add(ref d, 12) = Avx512F.Xor(Unsafe.Add(ref d, 12), v6);
                Unsafe.Add(ref d, 14) = Avx512F.Xor(Unsafe.Add(ref d, 14), v7);
            }

            SecureMemory.Clear(state);
        }

        // Returns R[n] = ref[n] ^ prev[n] and writes R[n] (or R[n] ^ dest[n] on later passes) to dest[n].
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static Vector512<ulong> Load(ref Vector512<ulong> refB, ref Vector512<ulong> refPrev, ref Vector512<ulong> refDest, int n, bool withXor)
        {
            var r = Avx512F.Xor(Unsafe.Add(ref refB, n), Unsafe.Add(ref refPrev, n));
            ref var d = ref Unsafe.Add(ref refDest, n);
            d = withXor ? Avx512F.Xor(r, d) : r;
            return r;
        }

        // fBlaMka: x + y + 2 * lo32(x) * lo32(y)
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static Vector512<ulong> MulAdd(Vector512<ulong> x, Vector512<ulong> y)
        {
            var z = Avx512F.Multiply(x.AsUInt32(), y.AsUInt32());
            return Avx512F.Add(Avx512F.Add(x, y), Avx512F.Add(z, z));
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static void G1(ref Vector512<ulong> a0, ref Vector512<ulong> b0, ref Vector512<ulong> c0, ref Vector512<ulong> d0, ref Vector512<ulong> a1, ref Vector512<ulong> b1, ref Vector512<ulong> c1, ref Vector512<ulong> d1)
        {
            a0 = MulAdd(a0, b0);
            a1 = MulAdd(a1, b1);
            d0 = Avx512F.RotateRight(Avx512F.Xor(d0, a0), 32);
            d1 = Avx512F.RotateRight(Avx512F.Xor(d1, a1), 32);
            c0 = MulAdd(c0, d0);
            c1 = MulAdd(c1, d1);
            b0 = Avx512F.RotateRight(Avx512F.Xor(b0, c0), 24);
            b1 = Avx512F.RotateRight(Avx512F.Xor(b1, c1), 24);
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static void G2(ref Vector512<ulong> a0, ref Vector512<ulong> b0, ref Vector512<ulong> c0, ref Vector512<ulong> d0, ref Vector512<ulong> a1, ref Vector512<ulong> b1, ref Vector512<ulong> c1, ref Vector512<ulong> d1)
        {
            a0 = MulAdd(a0, b0);
            a1 = MulAdd(a1, b1);
            d0 = Avx512F.RotateRight(Avx512F.Xor(d0, a0), 16);
            d1 = Avx512F.RotateRight(Avx512F.Xor(d1, a1), 16);
            c0 = MulAdd(c0, d0);
            c1 = MulAdd(c1, d1);
            b0 = Avx512F.RotateRight(Avx512F.Xor(b0, c0), 63);
            b1 = Avx512F.RotateRight(Avx512F.Xor(b1, c1), 63);
        }

        // _MM_SHUFFLE(z, y, x, w) == (z << 6) | (y << 4) | (x << 2) | w
        private const byte Shuffle0321 = 0b00_11_10_01;
        private const byte Shuffle1032 = 0b01_00_11_10;
        private const byte Shuffle2103 = 0b10_01_00_11;
        private const byte Shuffle1010 = 0b01_00_01_00;
        private const byte Shuffle3232 = 0b11_10_11_10;

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static void Diagonalize(ref Vector512<ulong> b0, ref Vector512<ulong> c0, ref Vector512<ulong> d0, ref Vector512<ulong> b1, ref Vector512<ulong> c1, ref Vector512<ulong> d1)
        {
            b0 = Avx512F.Permute4x64(b0, Shuffle0321);
            b1 = Avx512F.Permute4x64(b1, Shuffle0321);
            c0 = Avx512F.Permute4x64(c0, Shuffle1032);
            c1 = Avx512F.Permute4x64(c1, Shuffle1032);
            d0 = Avx512F.Permute4x64(d0, Shuffle2103);
            d1 = Avx512F.Permute4x64(d1, Shuffle2103);
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static void Undiagonalize(ref Vector512<ulong> b0, ref Vector512<ulong> c0, ref Vector512<ulong> d0, ref Vector512<ulong> b1, ref Vector512<ulong> c1, ref Vector512<ulong> d1)
        {
            b0 = Avx512F.Permute4x64(b0, Shuffle2103);
            b1 = Avx512F.Permute4x64(b1, Shuffle2103);
            c0 = Avx512F.Permute4x64(c0, Shuffle1032);
            c1 = Avx512F.Permute4x64(c1, Shuffle1032);
            d0 = Avx512F.Permute4x64(d0, Shuffle0321);
            d1 = Avx512F.Permute4x64(d1, Shuffle0321);
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static void Blake2Round(ref Vector512<ulong> a0, ref Vector512<ulong> b0, ref Vector512<ulong> c0, ref Vector512<ulong> d0, ref Vector512<ulong> a1, ref Vector512<ulong> b1, ref Vector512<ulong> c1, ref Vector512<ulong> d1)
        {
            G1(ref a0, ref b0, ref c0, ref d0, ref a1, ref b1, ref c1, ref d1);
            G2(ref a0, ref b0, ref c0, ref d0, ref a1, ref b1, ref c1, ref d1);
            Diagonalize(ref b0, ref c0, ref d0, ref b1, ref c1, ref d1);
            G1(ref a0, ref b0, ref c0, ref d0, ref a1, ref b1, ref c1, ref d1);
            G2(ref a0, ref b0, ref c0, ref d0, ref a1, ref b1, ref c1, ref d1);
            Undiagonalize(ref b0, ref c0, ref d0, ref b1, ref c1, ref d1);
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static void SwapHalves(ref Vector512<ulong> a0, ref Vector512<ulong> a1)
        {
            var t0 = Avx512F.Shuffle4x128(a0, a1, Shuffle1010);
            var t1 = Avx512F.Shuffle4x128(a0, a1, Shuffle3232);
            a0 = t0;
            a1 = t1;
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static void SwapQuarters(ref Vector512<ulong> a0, ref Vector512<ulong> a1)
        {
            SwapHalves(ref a0, ref a1);
            var quarters = Vector512.Create(0UL, 1, 4, 5, 2, 3, 6, 7);
            a0 = Avx512F.PermuteVar8x64(a0, quarters);
            a1 = Avx512F.PermuteVar8x64(a1, quarters);
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static void UnswapQuarters(ref Vector512<ulong> a0, ref Vector512<ulong> a1)
        {
            var quarters = Vector512.Create(0UL, 1, 4, 5, 2, 3, 6, 7);
            a0 = Avx512F.PermuteVar8x64(a0, quarters);
            a1 = Avx512F.PermuteVar8x64(a1, quarters);
            SwapHalves(ref a0, ref a1);
        }

        // BLAKE2_ROUND_1 in the reference implementation; note its parameter order (A0, C0, B0, D0, A1, C1, B1, D1).
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static void Blake2Round1(ref Vector512<ulong> a0, ref Vector512<ulong> c0, ref Vector512<ulong> b0, ref Vector512<ulong> d0, ref Vector512<ulong> a1, ref Vector512<ulong> c1, ref Vector512<ulong> b1, ref Vector512<ulong> d1)
        {
            SwapHalves(ref a0, ref b0);
            SwapHalves(ref c0, ref d0);
            SwapHalves(ref a1, ref b1);
            SwapHalves(ref c1, ref d1);
            Blake2Round(ref a0, ref b0, ref c0, ref d0, ref a1, ref b1, ref c1, ref d1);
            SwapHalves(ref a0, ref b0);
            SwapHalves(ref c0, ref d0);
            SwapHalves(ref a1, ref b1);
            SwapHalves(ref c1, ref d1);
        }

        // BLAKE2_ROUND_2 in the reference implementation, with parameters (A0, A1, B0, B1, C0, C1, D0, D1).
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static void Blake2Round2(ref Vector512<ulong> a0, ref Vector512<ulong> a1, ref Vector512<ulong> b0, ref Vector512<ulong> b1, ref Vector512<ulong> c0, ref Vector512<ulong> c1, ref Vector512<ulong> d0, ref Vector512<ulong> d1)
        {
            SwapQuarters(ref a0, ref a1);
            SwapQuarters(ref b0, ref b1);
            SwapQuarters(ref c0, ref c1);
            SwapQuarters(ref d0, ref d1);
            Blake2Round(ref a0, ref b0, ref c0, ref d0, ref a1, ref b1, ref c1, ref d1);
            UnswapQuarters(ref a0, ref a1);
            UnswapQuarters(ref b0, ref b1);
            UnswapQuarters(ref c0, ref c1);
            UnswapQuarters(ref d0, ref d1);
        }
    }
}
#endif
