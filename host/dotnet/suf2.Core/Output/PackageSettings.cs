namespace Suf2.Output;

internal sealed record PackageSettings(uint Family, Suf2EncryptionMode Encrypt, uint? MasterKeyId);
