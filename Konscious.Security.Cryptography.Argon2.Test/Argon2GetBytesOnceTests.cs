namespace Konscious.Security.Cryptography
{
    using System;
    using System.Text;
    using Xunit;

    public class Argon2GetBytesOnceTests
    {
        [Fact]
        public void SecondCallThrows()
        {
            using var argon2 = Create();
            argon2.GetBytes(16);

            Assert.Throws<InvalidOperationException>(() => argon2.GetBytes(16));
        }

        [Fact]
        public void ResetAllowsAnotherCall()
        {
            using var argon2 = Create();
            var first = argon2.GetBytes(32);

            argon2.Reset();

            Assert.Equal(first, argon2.GetBytes(32));
        }

        [Fact]
        public void RejectedParametersDoNotUseUpTheCall()
        {
            using var argon2 = Create();
            argon2.Iterations = 0;
            Assert.Throws<InvalidOperationException>(() => argon2.GetBytes(32));

            argon2.Iterations = 1;
            Assert.Equal(32, argon2.GetBytes(32).Length);
        }

        private static Argon2id Create() =>
            new Argon2id(Encoding.UTF8.GetBytes("password"))
            {
                Salt = Encoding.UTF8.GetBytes("salt value"),
                Iterations = 1,
                MemorySize = 64,
                DegreeOfParallelism = 1,
            };
    }
}
