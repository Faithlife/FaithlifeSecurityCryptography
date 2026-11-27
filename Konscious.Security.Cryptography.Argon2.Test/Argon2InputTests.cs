namespace Konscious.Security.Cryptography
{
    using System;
    using System.Text;
    using System.Threading.Tasks;
    using Xunit;

    public class Argon2InputTests
    {
        [Fact]
        public void ClearingPasswordArrayAfterConstructionDoesNotChangeHash()
        {
            using var expected = Create(Encoding.UTF8.GetBytes("password"));
            var password = Encoding.UTF8.GetBytes("password");
            using var argon2 = Create(password);

            Array.Clear(password, 0, password.Length);

            Assert.Equal(expected.GetBytes(32), argon2.GetBytes(32));
        }

        [Fact]
        public void ClearingInputArraysAfterSettingThemDoesNotChangeHash()
        {
            using var expected = Create(Encoding.UTF8.GetBytes("password"));
            expected.Salt = Encoding.UTF8.GetBytes("salt value");
            expected.KnownSecret = Encoding.UTF8.GetBytes("secret value");
            expected.AssociatedData = Encoding.UTF8.GetBytes("associated data");

            var salt = Encoding.UTF8.GetBytes("salt value");
            var secret = Encoding.UTF8.GetBytes("secret value");
            var associatedData = Encoding.UTF8.GetBytes("associated data");
            using var argon2 = Create(Encoding.UTF8.GetBytes("password"));
            argon2.Salt = salt;
            argon2.KnownSecret = secret;
            argon2.AssociatedData = associatedData;

            Array.Clear(salt, 0, salt.Length);
            Array.Clear(secret, 0, secret.Length);
            Array.Clear(associatedData, 0, associatedData.Length);

            Assert.Equal(expected.GetBytes(32), argon2.GetBytes(32));
        }

        [Fact]
        public async Task GetBytesAfterDisposeThrows()
        {
            var argon2 = Create(Encoding.UTF8.GetBytes("password"));
            argon2.Dispose();

            Assert.Throws<ObjectDisposedException>(() => argon2.GetBytes(32));
            await Assert.ThrowsAsync<ObjectDisposedException>(() => argon2.GetBytesAsync(32));
        }

        private static Argon2id Create(byte[] password) =>
            new Argon2id(password)
            {
                Salt = Encoding.UTF8.GetBytes("salt value"),
                Iterations = 1,
                MemorySize = 64,
                DegreeOfParallelism = 1,
            };
    }
}
