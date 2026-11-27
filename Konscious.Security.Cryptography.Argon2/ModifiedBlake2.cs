using System;
using System.Buffers.Binary;

namespace Konscious.Security.Cryptography
{
    internal static class ModifiedBlake2
    {

        private static ulong Rotate(ulong x, int y)
        {
            return (((x) >> (y)) ^ ((x) << (64 - (y))));
        }

        private unsafe static void ModifiedG(ulong *v, int a, int b, int c, int d)
        {
            var t = (v[a] & 0xffffffff) * (v[b] & 0xffffffff);
            v[a] = v[a] + v[b] + 2 * t;

            v[d] = Rotate(v[d] ^ v[a], 32);

            t = (v[c] & 0xffffffff) * (v[d] & 0xffffffff);
            v[c] = v[c] + v[d] + 2 * t;

            v[b] = Rotate(v[b] ^ v[c], 24);

            t = (v[a] & 0xffffffff) * (v[b] & 0xffffffff);
            v[a] = v[a] + v[b] + 2 * t;


            v[d] = Rotate(v[d] ^ v[a], 16);

            t = (v[c] & 0xffffffff) * (v[d] & 0xffffffff);
            v[c] = v[c] + v[d] + 2 * t;

            v[b] = Rotate(v[b] ^ v[c], 63);
        }

        public unsafe static void DoRoundColumns(ulong *v, int i)
        {
            i *= 16;
            ModifiedG(v,     i, i + 4,  i + 8, i + 12);
            ModifiedG(v, i + 1, i + 5,  i + 9, i + 13);
            ModifiedG(v, i + 2, i + 6, i + 10, i + 14);
            ModifiedG(v, i + 3, i + 7, i + 11, i + 15);
            ModifiedG(v,     i, i + 5, i + 10, i + 15);
            ModifiedG(v, i + 1, i + 6, i + 11, i + 12);
            ModifiedG(v, i + 2, i + 7,  i + 8, i + 13);
            ModifiedG(v, i + 3, i + 4,  i + 9, i + 14);
        }


        public unsafe static void DoRoundRows(ulong *v, int i)
        {
            i *= 2;
            ModifiedG(v,      i, i + 32, i + 64, i +  96);
            ModifiedG(v, i +  1, i + 33, i + 65, i +  97);
            ModifiedG(v, i + 16, i + 48, i + 80, i + 112);
            ModifiedG(v, i + 17, i + 49, i + 81, i + 113);
            ModifiedG(v,      i, i + 33, i + 80, i + 113);
            ModifiedG(v, i +  1, i + 48, i + 81, i +  96);
            ModifiedG(v, i + 16, i + 49, i + 64, i +  97);
            ModifiedG(v, i + 17, i + 32, i + 65, i + 112);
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
