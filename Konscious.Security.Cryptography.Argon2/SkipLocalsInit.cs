#if NET5_0_OR_GREATER
// Every stackalloc in this assembly is fully written before it is read, so skip zero-initializing them.
[module: System.Runtime.CompilerServices.SkipLocalsInit]
#endif
