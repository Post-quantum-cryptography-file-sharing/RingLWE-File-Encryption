namespace RingLWE_File_Encryption.Models;

public static class FileHelper
{
    public const string InputFolder = "Input";
    public const string StorageFolder = "Output";

    private static readonly byte[] Magic = "RLWE"u8.ToArray();

    public static (string FileName, byte[] Bytes) ReadInputFile()
    {
        var inputDir = Path.Combine(FindProjectRoot(), InputFolder);
        if (!Directory.Exists(inputDir))
            throw new DirectoryNotFoundException($"Input folder not found: {inputDir}");

        var files = Directory.GetFiles(inputDir)
            .Where(f => !Path.GetFileName(f).StartsWith('.'))
            .ToArray();

        if (files.Length != 1)
            throw new InvalidOperationException(
                $"Expected exactly one file in {inputDir}, found {files.Length}.");

        return (Path.GetFileName(files[0]), File.ReadAllBytes(files[0]));
    }

    public static int[] BytesToBits(byte[] bytes)
    {
        var bits = new int[bytes.Length * 8];
        for (var i = 0; i < bytes.Length; i++)
        for (var k = 0; k < 8; k++)
            bits[i * 8 + k] = (bytes[i] >> k) & 1;
        return bits;
    }

    public static byte[] BitsToBytes(int[] bits)
    {
        if (bits.Length % 8 != 0)
            throw new ArgumentException("Number of bits must be a multiple of 8.", nameof(bits));

        var bytes = new byte[bits.Length / 8];
        for (var i = 0; i < bytes.Length; i++)
        {
            var value = 0;
            for (var k = 0; k < 8; k++)
                value |= bits[i * 8 + k] << k;
            bytes[i] = (byte)value;
        }
        return bytes;
    }

    public static List<byte[]> SplitIntoBlocks(byte[] bytes, int blockSize)
    {
        var blocks = new List<byte[]>();
        for (var offset = 0; offset < bytes.Length; offset += blockSize)
        {
            var block = new byte[blockSize];
            Array.Copy(bytes, offset, block, 0, Math.Min(blockSize, bytes.Length - offset));
            blocks.Add(block);
        }
        return blocks;
    }

    public static string SaveEncryptedFile(Encryption encryption)
    {
        var path = Path.Combine(GetOutputDir(encryption.Optimized), Path.GetFileNameWithoutExtension(encryption.FileName) + ".rlwe");

        using var writer = new BinaryWriter(File.Create(path));
        writer.Write(Magic);
        writer.Write(encryption.FileName);
        writer.Write(encryption.OriginalLength);
        writer.Write(encryption.EncryptedBlocks.Count);

        foreach (var (c_aux, c_msg) in encryption.EncryptedBlocks)
        {
            foreach (var c in c_aux) writer.Write((ushort)c);
            foreach (var c in c_msg) writer.Write((ushort)c);
        }

        return path;
    }

    public static (string FileName, int OriginalLength, List<(int[] c_aux, int[] c_msg)> Blocks) ReadEncryptedFile(string path)
    {
        using var reader = new BinaryReader(File.OpenRead(path));

        if (!reader.ReadBytes(Magic.Length).SequenceEqual(Magic))
            throw new InvalidDataException($"{path} is not an encrypted file.");

        var fileName = reader.ReadString();
        var originalLength = reader.ReadInt32();
        var blockCount = reader.ReadInt32();

        var blocks = new List<(int[] c_aux, int[] c_msg)>(blockCount);
        for (var b = 0; b < blockCount; b++)
        {
            var c_aux = ReadPoly(reader);
            var c_msg = ReadPoly(reader);
            blocks.Add((c_aux, c_msg));
        }

        return (fileName, originalLength, blocks);
    }

    public static string SaveDecryptedFile(Decryption decryption)
    {
        var path = Path.Combine(GetOutputDir(decryption.Optimized), decryption.FileName);

        File.WriteAllBytes(path, decryption.DecryptedBytes);
        return path;
    }

    private static string GetOutputDir(bool optimized)
        => Directory.CreateDirectory(Path.Combine(FindProjectRoot(), StorageFolder, optimized ? "Optimized" : "Original")).FullName;

    private static int[] ReadPoly(BinaryReader reader)
    {
        var p = new int[Key.n];
        for (var i = 0; i < Key.n; i++) p[i] = reader.ReadUInt16();
        return p;
    }

    private static string FindProjectRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null && dir.GetFiles("*.csproj").Length == 0)
            dir = dir.Parent;
        return dir?.FullName ?? Directory.GetCurrentDirectory();
    }
}
