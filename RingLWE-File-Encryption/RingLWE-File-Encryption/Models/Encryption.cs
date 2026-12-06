namespace RingLWE_File_Encryption.Models;

public class Encryption
{
    private readonly Key key;
    private readonly (string FileName, byte[] Bytes) file;

    public string FileName => file.FileName;

    public int OriginalLength => file.Bytes.Length;

    public bool Optimized { get; }

    public List<(int[] c_aux, int[] c_msg)> EncryptedBlocks { get; } = new();

    public Encryption(Key key, (string FileName, byte[] Bytes) file, bool optimized = false)
    {
        this.key = key;
        this.file = file;
        Optimized = optimized;

        var blockSize = optimized ? Key.BytesPerBlockOptimized : Key.BytesPerBlock;
        var blocks = FileHelper.SplitIntoBlocks(file.Bytes, blockSize);

        var results = new (int[] c_aux, int[] c_msg)[blocks.Count];
        Parallel.For(0, blocks.Count, i =>
        {
            var m = FileHelper.BytesToBits(blocks[i]);
            results[i] = optimized ? encryptOptimized(m) : encrypt(m);
        });

        EncryptedBlocks.AddRange(results);
    }

    private (int[] c_aux, int[] c_msg) encrypt(int[] m)
    {
        var mbx = new int[Key.n];
        for (var i = 0; i < Key.n; i++)
            mbx[i] = enc(m[i]);

        return EncryptMessage(mbx);
    }

    private (int[] c_aux, int[] c_msg) encryptOptimized(int[] m)
    {
        var mbx = new int[Key.n];
        for (var i = 0; i < Key.n; i++)
            mbx[i] = encOptimized(m[2 * i] | (m[2 * i + 1] << 1));

        return EncryptMessage(mbx);
    }

    private (int[] c_aux, int[] c_msg) EncryptMessage(int[] mbx)
    {
        var (t, a) = key.GetPublicKey();

        var r = RandPoly.FromDistribution(Key.n, Key.GaussianDistribution);
        var e_aux = RandPoly.FromDistribution(Key.n, Key.GaussianDistribution);
        var e_msg = RandPoly.FromDistribution(Key.n, Key.GaussianDistribution);

        var c_aux = PolyMath.Add(PolyMath.Multiply(a, r, Key.q), e_aux, Key.q);
        var c_msg = PolyMath.Add(PolyMath.Add(PolyMath.Multiply(t, r, Key.q), e_msg, Key.q), mbx, Key.q);

        return (c_aux, c_msg);
    }

    private static int enc(int mi)
        => Key.q / 2 * mi;

    private static int encOptimized(int twoBits)
        => Key.Mask[twoBits] * Key.q / 4;
}
