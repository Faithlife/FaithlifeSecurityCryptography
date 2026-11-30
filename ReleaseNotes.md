# Release Notes

## 2.0.0

This is the first release of this fork of [Konscious.Security.Cryptography](https://github.com/kmaragon/Konscious.Security.Cryptography) by Keef Aragon.

* **Breaking** Rename the package to `Faithlife.Security.Cryptography.Argon2` and the namespace to `Faithlife.Security.Cryptography`.
* **Breaking** Target .NET Standard 2.0, .NET Framework 4.6.2, .NET 8, and .NET 10. Drop .NET Standard 1.3, .NET Framework 4.6, and .NET 6.
* **Breaking** `GetBytes` validates parameters against RFC 9106 before doing any work. It rejects an output length below 4 bytes (`ArgumentOutOfRangeException`), a missing salt or one shorter than 8 bytes, less than 8 KiB of memory per lane (4 KiB per lane was previously accepted, producing hashes that other implementations can't verify), and more than 2^24 - 1 lanes.
* **Breaking** `GetBytes` can be called only once per instance, because repeated calls returned the same bytes instead of the next bytes of a stream. Call `Reset` or create a new instance to hash again.
* **Breaking** `MemorySize` is limited to 16 GiB in total, instead of 16 GiB per lane.
* **Breaking** Throw `PlatformNotSupportedException` on big-endian platforms, which produced incorrect hashes.
* Add `Argon2id.DeriveKey`, a one-shot method like `Rfc2898DeriveBytes.Pbkdf2`, which rents its working memory from `ArrayPool<ulong>.Shared`.
* Add `IArgon2MemoryAllocator` and the `Argon2.MemoryAllocator` property so that callers can pool the working memory. (Contributed by [Justin Ryan](https://github.com/quidryan).)
* Obsolete `GetBytesAsync`; Argon2 does no asynchronous work, so it now runs synchronously.
* Copy the password, salt, secret, and associated data, so that callers can clear their arrays; `Dispose` clears the copies of the password and secret, and `GetBytes` throws `ObjectDisposedException` after `Dispose`.
* Clear the working memory and intermediate secrets (such as H0) after hashing.
* Use AVX2 for the compression function on .NET 8+ when the CPU supports it. (Contributed by [Keef Aragon](https://github.com/kmaragon).)
* Use AVX-512 for the compression function on .NET 8+ when the CPU supports it.
* Improve performance and reduce allocations: one working buffer per hash, `Parallel.For` for the lanes, and faster scalar compression.
* Support .NET 10 (contributed by [Nicolas Gramlich](https://github.com/nicolasgramlich)) and nullable reference types (contributed by [Bruce Bowyer-Smyth](https://github.com/bbowyersmyth)).

## 1.3.1 and earlier

See [Konscious.Security.Cryptography](https://github.com/kmaragon/Konscious.Security.Cryptography) and its [NuGet package](https://www.nuget.org/packages/Konscious.Security.Cryptography.Argon2/).
