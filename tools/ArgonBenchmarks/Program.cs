using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using BenchmarkDotNet.Attributes;
using BenchmarkDotNet.Jobs;
using BenchmarkDotNet.Running;
using Faithlife.Security.Cryptography;
using Org.BouncyCastle.Crypto.Generators;
using BouncyCastleArgon2Parameters = Org.BouncyCastle.Crypto.Parameters.Argon2Parameters;
using FastArgon2 = Argon2DotnetFast.Argon2;
using FastArgon2Hasher = Argon2DotnetFast.Argon2Hasher;
using FastArgon2Parameters = Argon2DotnetFast.Argon2Parameters;
using FastArgon2Type = Argon2DotnetFast.Argon2Type;

namespace ArgonBenchmarks
{
    internal static class Program
    {
        public static void Main(string[] args) => BenchmarkSwitcher.FromAssembly(typeof(Program).Assembly).Run(args);
    }

    /// <summary>
    /// Compares Argon2id implementations: this library, Argon2DotnetFast (one-shot and reusable), and BouncyCastle.
    /// </summary>
    [MemoryDiagnoser]
    [SimpleJob(RuntimeMoniker.Net472)]
    [SimpleJob(RuntimeMoniker.Net10_0)]
    public class Argon2idComparison
    {
        public static IEnumerable<string> ParameterSets => s_parameterSets.Keys;

        [ParamsSource(nameof(ParameterSets))]
        public string Parameters { get; set; } = "";

        [GlobalSetup]
        public void GlobalSetup()
        {
            (_memorySize, _iterations, _parallelism) = s_parameterSets[Parameters];
            _fastParameters = new FastArgon2Parameters(FastArgon2Type.Id, _memorySize, _iterations, _parallelism, OutputLength);
            _fastHasher = new FastArgon2Hasher(_fastParameters);
            _bouncyCastleParameters = new BouncyCastleArgon2Parameters.Builder(BouncyCastleArgon2Parameters.Argon2id)
                .WithVersion(BouncyCastleArgon2Parameters.Version13)
                .WithIterations(_iterations).WithMemoryAsKB(_memorySize).WithParallelism(_parallelism)
                .WithSalt(s_salt).Build();

            // all implementations must agree before they're compared
            var expected = BouncyCastle();
            if (!Faithlife().SequenceEqual(expected) || !FastOneShot().SequenceEqual(expected) || !FastReusable().SequenceEqual(expected))
                throw new InvalidOperationException($"Argon2id implementations disagree for {Parameters}");
        }

        [GlobalCleanup]
        public void GlobalCleanup() => _fastHasher?.Dispose();

        [Benchmark(Baseline = true)]
        public byte[] Faithlife() => Argon2id.DeriveKey(s_password, s_salt, _iterations, _memorySize, _parallelism, OutputLength);

        [Benchmark]
        public byte[] FastOneShot() => FastArgon2.Hash(_fastParameters, s_password, s_salt);

        [Benchmark]
        public byte[] FastReusable() => _fastHasher!.Hash(s_password, s_salt);

        [Benchmark]
        public byte[] BouncyCastle()
        {
            var generator = new Argon2BytesGenerator();
            generator.Init(_bouncyCastleParameters);
            var output = new byte[OutputLength];
            generator.GenerateBytes(s_password, output);
            return output;
        }

        private const int OutputLength = 32;

        private static readonly Dictionary<string, (int MemorySize, int Iterations, int Parallelism)> s_parameterSets = new Dictionary<string, (int, int, int)>
        {
            ["OWASP 19 MiB t=2 p=1"] = (19 * 1024, 2, 1),
            ["64 MiB t=2 p=1"] = (64 * 1024, 2, 1), // recommended by https://words.filippo.io/right-answers/
            ["RFC 9106 64 MiB t=3 p=4"] = (64 * 1024, 3, 4),
            ["256 MiB t=1 p=4"] = (256 * 1024, 1, 4),
        };

        private static readonly byte[] s_password = Encoding.UTF8.GetBytes("correct horse battery staple");
        private static readonly byte[] s_salt = Encoding.UTF8.GetBytes("0123456789abcdef");

        private int _memorySize;
        private int _iterations;
        private int _parallelism;
        private FastArgon2Parameters _fastParameters;
        private FastArgon2Hasher? _fastHasher;
        private BouncyCastleArgon2Parameters _bouncyCastleParameters = null!;
    }
}
