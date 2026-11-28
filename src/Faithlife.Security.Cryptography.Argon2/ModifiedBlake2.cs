using System;
using System.Buffers.Binary;
using System.Runtime.CompilerServices;

namespace Faithlife.Security.Cryptography
{
    internal static class ModifiedBlake2
    {

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static ulong Rotate(ulong x, int y) => (x >> y) | (x << (64 - y));

        // fBlaMka: x + y + 2 * lo32(x) * lo32(y)
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static ulong MulAdd(ulong x, ulong y) => x + y + 2 * ((x & 0xffffffff) * (y & 0xffffffff));

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static void ModifiedG(ref ulong a, ref ulong b, ref ulong c, ref ulong d)
        {
            a = MulAdd(a, b);
            d = Rotate(d ^ a, 32);
            c = MulAdd(c, d);
            b = Rotate(b ^ c, 24);
            a = MulAdd(a, b);
            d = Rotate(d ^ a, 16);
            c = MulAdd(c, d);
            b = Rotate(b ^ c, 63);
        }

        // The BLAKE2 round on 16 words, computed in locals so that the JIT keeps them in registers.
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static void Round(ref ulong v0, ref ulong v1, ref ulong v2, ref ulong v3, ref ulong v4, ref ulong v5, ref ulong v6, ref ulong v7,
            ref ulong v8, ref ulong v9, ref ulong v10, ref ulong v11, ref ulong v12, ref ulong v13, ref ulong v14, ref ulong v15)
        {
            ModifiedG(ref v0, ref v4, ref v8, ref v12);
            ModifiedG(ref v1, ref v5, ref v9, ref v13);
            ModifiedG(ref v2, ref v6, ref v10, ref v14);
            ModifiedG(ref v3, ref v7, ref v11, ref v15);
            ModifiedG(ref v0, ref v5, ref v10, ref v15);
            ModifiedG(ref v1, ref v6, ref v11, ref v12);
            ModifiedG(ref v2, ref v7, ref v8, ref v13);
            ModifiedG(ref v3, ref v4, ref v9, ref v14);
        }

        /// <summary>
        /// The Argon2 compression function G: dest = P(R) ^ R, or P(R) ^ R ^ dest when <paramref name="withXor"/>,
        /// where R = ref ^ prev and P applies the round to each row and then to each column of R.
        /// </summary>
        public unsafe static void Compress(ulong* dest, ulong* refb, ulong* prev, bool withXor)
        {
            var tmp = stackalloc ulong[128];

            // The row rounds load R directly (and write R, or R ^ dest, to dest).
            for (var i = 0; i < 8; i++)
            {
                var o = 16 * i;
                ulong v0 = Load(dest, refb, prev, o + 0, withXor), v1 = Load(dest, refb, prev, o + 1, withXor);
                ulong v2 = Load(dest, refb, prev, o + 2, withXor), v3 = Load(dest, refb, prev, o + 3, withXor);
                ulong v4 = Load(dest, refb, prev, o + 4, withXor), v5 = Load(dest, refb, prev, o + 5, withXor);
                ulong v6 = Load(dest, refb, prev, o + 6, withXor), v7 = Load(dest, refb, prev, o + 7, withXor);
                ulong v8 = Load(dest, refb, prev, o + 8, withXor), v9 = Load(dest, refb, prev, o + 9, withXor);
                ulong v10 = Load(dest, refb, prev, o + 10, withXor), v11 = Load(dest, refb, prev, o + 11, withXor);
                ulong v12 = Load(dest, refb, prev, o + 12, withXor), v13 = Load(dest, refb, prev, o + 13, withXor);
                ulong v14 = Load(dest, refb, prev, o + 14, withXor), v15 = Load(dest, refb, prev, o + 15, withXor);
                Round(ref v0, ref v1, ref v2, ref v3, ref v4, ref v5, ref v6, ref v7, ref v8, ref v9, ref v10, ref v11, ref v12, ref v13, ref v14, ref v15);
                var p = tmp + o;
                p[0] = v0; p[1] = v1; p[2] = v2; p[3] = v3; p[4] = v4; p[5] = v5; p[6] = v6; p[7] = v7;
                p[8] = v8; p[9] = v9; p[10] = v10; p[11] = v11; p[12] = v12; p[13] = v13; p[14] = v14; p[15] = v15;
            }

            // The column rounds (words 2i and 2i + 1 of each row), which come last, XOR their results into dest.
            for (var i = 0; i < 8; i++)
            {
                var p = tmp + 2 * i;
                ulong v0 = p[0], v1 = p[1], v2 = p[16], v3 = p[17], v4 = p[32], v5 = p[33], v6 = p[48], v7 = p[49];
                ulong v8 = p[64], v9 = p[65], v10 = p[80], v11 = p[81], v12 = p[96], v13 = p[97], v14 = p[112], v15 = p[113];
                Round(ref v0, ref v1, ref v2, ref v3, ref v4, ref v5, ref v6, ref v7, ref v8, ref v9, ref v10, ref v11, ref v12, ref v13, ref v14, ref v15);
                var d = dest + 2 * i;
                d[0] ^= v0; d[1] ^= v1; d[16] ^= v2; d[17] ^= v3; d[32] ^= v4; d[33] ^= v5; d[48] ^= v6; d[49] ^= v7;
                d[64] ^= v8; d[65] ^= v9; d[80] ^= v10; d[81] ^= v11; d[96] ^= v12; d[97] ^= v13; d[112] ^= v14; d[113] ^= v15;
            }

            SecureMemory.Clear(new Span<ulong>(tmp, 128));
        }

        // Returns R[n] = ref[n] ^ prev[n] and writes R[n] (or R[n] ^ dest[n] on later passes) to dest[n].
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private unsafe static ulong Load(ulong* dest, ulong* refb, ulong* prev, int n, bool withXor)
        {
            var r = refb[n] ^ prev[n];
            dest[n] = withXor ? dest[n] ^ r : r;
            return r;
        }

        /// <summary>
        /// The variable-length hash function H' from RFC 9106, section 3.3; the output length is the length of <paramref name="output"/>.
        /// </summary>
        public static void HPrime(ReadOnlySpan<byte> input, Span<byte> output)
        {
            Span<byte> length = stackalloc byte[4];
            BinaryPrimitives.WriteInt32LittleEndian(length, output.Length);

            if (output.Length <= 64)
            {
                var blake2 = Blake2bHash.Create(output.Length);
                blake2.Initialize(null);
                blake2.Update(length);
                blake2.Update(input);
                blake2.Final(output);
                return;
            }

            // V1 = H^(64)(LE32(T) || A); output the first 32 bytes of each V_i, then all of the last one
            Span<byte> v = stackalloc byte[64];
            var first = Blake2bHash.Create(64);
            first.Initialize(null);
            first.Update(length);
            first.Update(input);
            first.Final(v);

            var offset = 0;
            var remaining = output.Length;
            while (remaining > 64)
            {
                v.Slice(0, 32).CopyTo(output.Slice(offset));
                offset += 32;
                remaining -= 32;

                if (remaining > 64)
                    Blake2bHash.Hash(v, v);
            }

            Blake2bHash.Hash(v, output.Slice(offset, remaining));
            SecureMemory.Clear(v);
        }
    }
}
