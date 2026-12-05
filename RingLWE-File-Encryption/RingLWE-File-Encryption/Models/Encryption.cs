namespace RingLWE_File_Encryption.Models;

public class Encryption
{
    private readonly Key key;
    private readonly (string FileName, byte[] Bytes) file;

    public string FileName => file.FileName;

    public int OriginalLength => file.Bytes.Length;

    public List<(int[] c_aux, int[] c_msg)> EncryptedBlocks { get; } = new();

    public Encryption(Key key, (string FileName, byte[] Bytes) file)
    {
        this.key = key;
        this.file = file;

        var blocks = FileHelper.SplitIntoBlocks(file.Bytes, Key.BytesPerBlock);
        
        var results = new (int[] c_aux, int[] c_msg)[blocks.Count];
        Parallel.For(0, blocks.Count, i =>
        {
            var m = FileHelper.BytesToBits(blocks[i]);
            results[i] = EncryptBlock(m);
        });

        EncryptedBlocks.AddRange(results);
    }

    private (int[] c_aux, int[] c_msg) EncryptBlock(int[] m)
    {
        var (t, a) = key.GetPublicKey();

        var r = RandPoly.FromDistribution(Key.n, Key.GaussianDistribution);
        var e_aux = RandPoly.FromDistribution(Key.n, Key.GaussianDistribution);
        var e_msg = RandPoly.FromDistribution(Key.n, Key.GaussianDistribution);

        var mbx = m.Select(enc).ToArray();

        var c_aux = PolyMath.Add(PolyMath.Multiply(a, r, Key.q), e_aux, Key.q);
        var c_msg = PolyMath.Add(PolyMath.Add(PolyMath.Multiply(t, r, Key.q), e_msg, Key.q), mbx, Key.q);

        return (c_aux, c_msg);
    }

    private static int enc(int mi)
        => Key.q / 2 * mi;
}
