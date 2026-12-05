namespace RingLWE_File_Encryption.Models;

public class Decryption
{
    private readonly Key Key;
    private (string FileName, int OriginalLength, List<(int[] c_aux, int[] c_msg)> Blocks) EncryptedFile;

    public string FileName => EncryptedFile.FileName;

    public byte[] DecryptedBytes { get; }

    public Decryption(Key key,
        (string FileName, int OriginalLength, List<(int[] c_aux, int[] c_msg)> Blocks) encryptedFile)
    {
        Key = key;
        EncryptedFile = encryptedFile;

        var bytes = new List<byte>(encryptedFile.Blocks.Count * Key.BytesPerBlock);
        foreach (var block in encryptedFile.Blocks)
        {
            var bits = DecryptBlock(block);
            bytes.AddRange(FileHelper.BitsToBytes(bits));
        }

        DecryptedBytes = bytes.Take(encryptedFile.OriginalLength).ToArray();
    }

    private int[] DecryptBlock((int[] c_aux, int[] c_msg) block)
    {
        int[] m = PolyMath.Subtract(block.c_msg, PolyMath.Multiply(block.c_aux, Key.GetPrivateKey(), Key.q), Key.q);
        return m.Select(c => dec(c)).ToArray();
    }

    private int dec(int c)
    {
        if (c <= Math.Floor(Key.q / 4.0) || Key.q - Math.Floor(Key.q / 4.0) <= c)
            return 0;
        return 1;
    }
}
