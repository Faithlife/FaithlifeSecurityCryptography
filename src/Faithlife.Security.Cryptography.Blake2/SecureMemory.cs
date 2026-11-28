namespace Faithlife.Security.Cryptography
{
    using System;
#if NET
    using System.Runtime.InteropServices;
    using System.Security.Cryptography;
#endif

    internal static class SecureMemory
    {
        /// <summary>
        /// Clears memory that held secret data; on .NET, the clearing can't be optimized away even if the memory isn't read again.
        /// </summary>
        public static void Clear(Span<ulong> span)
        {
#if NET
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(span));
#else
            span.Clear();
#endif
        }

        /// <inheritdoc cref="Clear(Span{ulong})"/>
        public static void Clear(Span<byte> span)
        {
#if NET
            CryptographicOperations.ZeroMemory(span);
#else
            span.Clear();
#endif
        }
    }
}
