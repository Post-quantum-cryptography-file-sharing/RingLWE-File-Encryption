using System.Diagnostics;
using RingLWE_File_Encryption.Models;

namespace RingLWE_File_Encryption;

public static class Program
{
    public static void Main(string[] args)
    {
        var key = new Key();

        var file = FileHelper.ReadInputFile();

        Console.WriteLine("Original (1 bit per coefficient)");
        Run(key, file, optimized: false);

        Console.WriteLine();
        Console.WriteLine("Optimized (2 bits per coefficient)");
        Run(key, file, optimized: true);
    }

    private static void Run(Key key, (string FileName, byte[] Bytes) file, bool optimized)
    {
        var watch = Stopwatch.StartNew();
        var encryption = new Encryption(key, file, optimized);
        var encryptedPath = FileHelper.SaveEncryptedFile(encryption);

        Console.WriteLine($"Encryption: {watch.Elapsed.TotalSeconds:F2} seconds");

        watch.Restart();
        var encryptedFile = FileHelper.ReadEncryptedFile(encryptedPath);
        var decryption = new Decryption(key, encryptedFile, optimized);
        FileHelper.SaveDecryptedFile(decryption);

        Console.WriteLine($"Decryption: {watch.Elapsed.TotalSeconds:F2} seconds");

        var originalSize = file.Bytes.Length;
        var encryptedSize = new FileInfo(encryptedPath).Length;

        Console.WriteLine($"Encrypted {ToMb(encryptedSize):F2} MB vs original {ToMb(originalSize):F2} MB " +
                          $"({(double)encryptedSize / originalSize:F1}x larger)");

        var decryptedCorrectly = decryption.DecryptedBytes.SequenceEqual(file.Bytes);
        Console.WriteLine(decryptedCorrectly
            ? "The decrypted file is identical to the original."
            : "The decrypted file differs from the original.");
    }

    private static double ToMb(long bytes)
        => bytes / (1024.0 * 1024.0);
}
