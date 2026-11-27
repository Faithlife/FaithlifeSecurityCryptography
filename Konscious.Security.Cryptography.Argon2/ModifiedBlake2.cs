using System;
using System.Buffers.Binary;
using System.Runtime.CompilerServices;

namespace Konscious.Security.Cryptography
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

        // Applies the round to the 16 consecutive words of row i.
        public unsafe static void DoRoundColumns(ulong *v, int i)
        {
            var p = v + 16 * i;
            ulong v0 = p[0], v1 = p[1], v2 = p[2], v3 = p[3], v4 = p[4], v5 = p[5], v6 = p[6], v7 = p[7];
            ulong v8 = p[8], v9 = p[9], v10 = p[10], v11 = p[11], v12 = p[12], v13 = p[13], v14 = p[14], v15 = p[15];
            Round(ref v0, ref v1, ref v2, ref v3, ref v4, ref v5, ref v6, ref v7, ref v8, ref v9, ref v10, ref v11, ref v12, ref v13, ref v14, ref v15);
            p[0] = v0; p[1] = v1; p[2] = v2; p[3] = v3; p[4] = v4; p[5] = v5; p[6] = v6; p[7] = v7;
            p[8] = v8; p[9] = v9; p[10] = v10; p[11] = v11; p[12] = v12; p[13] = v13; p[14] = v14; p[15] = v15;
        }

        // Applies the round to the 16 words of column i: words 2i and 2i + 1 of each row.
        public unsafe static void DoRoundRows(ulong *v, int i)
        {
            var p = v + 2 * i;
            ulong v0 = p[0], v1 = p[1], v2 = p[16], v3 = p[17], v4 = p[32], v5 = p[33], v6 = p[48], v7 = p[49];
            ulong v8 = p[64], v9 = p[65], v10 = p[80], v11 = p[81], v12 = p[96], v13 = p[97], v14 = p[112], v15 = p[113];
            Round(ref v0, ref v1, ref v2, ref v3, ref v4, ref v5, ref v6, ref v7, ref v8, ref v9, ref v10, ref v11, ref v12, ref v13, ref v14, ref v15);
            p[0] = v0; p[1] = v1; p[16] = v2; p[17] = v3; p[32] = v4; p[33] = v5; p[48] = v6; p[49] = v7;
            p[64] = v8; p[65] = v9; p[80] = v10; p[81] = v11; p[96] = v12; p[97] = v13; p[112] = v14; p[113] = v15;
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
            v.Clear();
        }
    }
}
