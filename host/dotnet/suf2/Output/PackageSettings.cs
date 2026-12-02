namespace Suf2.Output;

internal enum EncryptionMode { None, Firmware, All }

internal sealed record PackageSettings(string Output, uint Family, EncryptionMode Encrypt,
    uint? MasterKeyId);
