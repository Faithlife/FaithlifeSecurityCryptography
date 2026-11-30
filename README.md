# Faithlife.Security.Cryptography

Argon2 password hashing ([RFC 9106](https://www.rfc-editor.org/rfc/rfc9106)).

[![NuGet](https://img.shields.io/nuget/v/Faithlife.Security.Cryptography.Argon2.svg)](https://www.nuget.org/packages/Faithlife.Security.Cryptography.Argon2)

[Release Notes](ReleaseNotes.md)

This is a fork of [Konscious.Security.Cryptography](https://github.com/kmaragon/Konscious.Security.Cryptography) by Keef Aragon.

## Installation

```
dotnet add package Faithlife.Security.Cryptography.Argon2
```

## Usage

Use `Argon2id.DeriveKey` to hash a password:

```csharp
using System.Security.Cryptography;
using System.Text;
using Faithlife.Security.Cryptography;

byte[] password = Encoding.UTF8.GetBytes(thePassword);
byte[] salt = RandomNumberGenerator.GetBytes(16);

// the second recommended option from RFC 9106, section 4: a 16-byte salt, 3 passes, 64 MiB of memory, 4 lanes, and a 32-byte output
byte[] hash = Argon2id.DeriveKey(password, salt, iterations: 3, memorySize: 65536, degreeOfParallelism: 4, outputLength: 32);
```

Store the salt and the parameters with the hash. To verify a password, hash it again with the same salt and parameters, then compare the results with `CryptographicOperations.FixedTimeEquals`.

`memorySize` is in KiB. RFC 9106 requires a salt of at least 8 bytes (16 random bytes are recommended), at least 8 KiB of memory per lane, and an output of at least 4 bytes; this implementation produces up to 1024 bytes.

### The `Argon2` classes

`Argon2id`, `Argon2i`, and `Argon2d` derive from `System.Security.Cryptography.DeriveBytes`. They also support a secret key (`KnownSecret`) and associated data (`AssociatedData`). Use Argon2id unless you have a specific reason to choose another type.

```csharp
using var argon2 = new Argon2id(password)
{
    Salt = salt,
    KnownSecret = secretKey,
    Iterations = 3,
    MemorySize = 65536,
    DegreeOfParallelism = 4,
};
byte[] hash = argon2.GetBytes(32);
```

`GetBytes` computes the whole hash, and the output length is an input to the hash, so it can be called only once per instance; call `Reset` to compute it again. The lanes are processed in parallel.

Each hash allocates `memorySize` KiB of working memory. To reuse that memory across hashes, set `MemoryAllocator` to an `IArgon2MemoryAllocator` implementation. (`Argon2id.DeriveKey` already rents it from `ArrayPool<ulong>.Shared`.) The memory is cleared before it is returned.

## License

[MIT](LICENSE)
