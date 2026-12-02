using System.Buffers.Binary;
using System.Security.Cryptography;
using Suf2.Format;

namespace Suf2.Output;

internal sealed class PackageBlockEncoder : IDisposable
{
    internal const uint ManifestFlags = 10;
    internal const uint ImageFlags = 8;

    private readonly PackageSettings _settings;
    private readonly uint _count;
    private readonly byte[] _salt = new byte[16];
    private readonly byte[]? _packageKey;
    private readonly AesGcm? _aes;
    private readonly byte[] _block = new byte[Uf2Format.BlockSize];
    private readonly byte[] _nonce = new byte[12];
    private readonly byte[] _aad = new byte[68];

    internal PackageBlockEncoder(PackageSettings settings, uint count, byte[]? masterKey)
    {
        _settings = settings;
        _count = count;
        "SUF2-PACKAGE-BLOCK-AEAD\0"u8.CopyTo(_aad);
        if (masterKey is null)
            return;
        RandomNumberGenerator.Fill(_salt);
        _packageKey = HKDF.DeriveKey(HashAlgorithmName.SHA256, masterKey, 32, _salt,
            "SUF2-PACKAGE-AEAD-v1"u8.ToArray());
        _aes = new AesGcm(_packageKey, 16);
    }

    // The returned buffer is reused by the next call.
    internal byte[] Encode(uint number, uint flags, uint target, ReadOnlySpan<byte> content)
    {
        Array.Clear(_block);
        var useful = (uint)content.Length;
        var encrypted = _aes is not null &&
            (_settings.Encrypt == Suf2EncryptionMode.All || flags == ImageFlags);
        var masterId = encrypted ? _settings.MasterKeyId.GetValueOrDefault() : 0;
        if (encrypted)
            flags++;
        Put(_block, 0, Suf2BlockFormat.MagicStart);
        Put(_block, 4, Uf2Format.MagicStart1);
        Put(_block, 8, Suf2BlockFormat.OuterFlags);
        Put(_block, 12, target);
        Put(_block, 16, 4 * ((44 + useful + 3) / 4));
        Put(_block, 20, number);
        Put(_block, 24, _count);
        Put(_block, 28, _settings.Family);
        Put(_block, 32, useful);
        Put(_block, 36, flags);
        Put(_block, 40, masterId);
        if (encrypted && _aes is not null)
        {
            _salt.CopyTo(_block, 44);
            Put(_aad, 24, _settings.Family);
            Put(_aad, 28, flags);
            Put(_aad, 32, masterId);
            Put(_aad, 36, _count);
            Put(_aad, 40, number);
            Put(_aad, 44, target);
            Put(_aad, 48, useful);
            _salt.CopyTo(_aad, 52);
            Put(_nonce, 0, number);
            _aes.Encrypt(_nonce, content, _block.AsSpan(76, content.Length),
                _block.AsSpan(60, 16), _aad);
        }
        else
            content.CopyTo(_block.AsSpan(76));
        Put(_block, Uf2Format.EndMagicOffset, Uf2Format.MagicEnd);
        return _block;
    }

    public void Dispose()
    {
        _aes?.Dispose();
        if (_packageKey is not null)
            CryptographicOperations.ZeroMemory(_packageKey);
    }

    private static void Put(byte[] bytes, int offset, uint value) =>
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(offset, 4), value);
}
