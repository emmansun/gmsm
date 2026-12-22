OpenSSL can generate private keys in both "traditional format" and PKCS#8 format. Newer applications are advised to use more secure PKCS#8 format. Go standard crypto package provides a [function](http://golang.org/pkg/crypto/x509/#ParsePKCS8PrivateKey) to parse private key in PKCS#8 format. There is a limitation to this function. It can only handle unencrypted PKCS#8 private keys. To use this function, the user has to save the private key in file without encryption, which is a bad practice to leave private keys unprotected on file systems. In addition, Go standard package lacks the functions to convert RSA/ECDSA private keys into PKCS#8 format.

pkcs8 package fills the gap here. It implements functions to process private keys in PKCS#8 format, as defined in [RFC5208](https://tools.ietf.org/html/rfc5208) and [RFC5958](https://tools.ietf.org/html/rfc5958). It can handle both unencrypted PKCS#8 PrivateKeyInfo format and EncryptedPrivateKeyInfo format with PKCS#5 PBES1 and PBES2 (including ShangMi PBES2) algorithms. Unencrypted key parsing and algorithm-specific encoding are delegated to package `smx509`, which supports RSA, ECDSA, Ed25519, X25519, SM2, SM9, ML-DSA, ML-KEM and SLH-DSA keys.

## Parsing behavior and compatibility

- `ParsePrivateKey` and `ParsePKCS8PrivateKey` treat a nil or empty password as "unencrypted". `MarshalPrivateKey` and `ConvertPrivateKeyToPKCS8` likewise emit an unencrypted PrivateKeyInfo for a nil or empty password.
- `ParsePKCS8PrivateKey`-style helpers accept at most one password argument; passing more returns `pkcs8.ErrTooManyPasswords`.
- Encrypted private key parsing rejects trailing data after `EncryptedPrivateKeyInfo` (`pkcs8.ErrTrailingData`) and malformed or trailing PBES2 parameters (`pkcs8.ErrInvalidPBES2Parameters`). PBES1, KDF and cipher parameter decoders in `pkcs` also reject trailing data.
- The returned `pkcs.KDFParameters` from `ParsePrivateKey` is nil for unencrypted keys and PBES1 keys, and non-nil for PBES2 keys.
- `Opts`, `PBKDF2Opts`, `ScryptOpts`, `DefaultOpts` and the hash constants are compatibility re-exports from package `pkcs`. `DefaultOpts` initially points to the same `pkcs.PBES2Opts` value as `pkcs.DefaultOpts`; mutate it only during single-threaded initialization, or pass an explicit `pkcs.PBESEncrypter` to `MarshalPrivateKey`.

## KDF parameter limits

When decrypting a password-protected PKCS #8 private key, KDF parameters (PBES1/PBKDF2 iteration counts and scrypt `N`/`r`/`p`) come from untrusted input. Before deriving the key, the `pkcs` package validates them and returns `pkcs.ErrKDFParametersOutOfRange` when they are invalid or exceed the configured resource limits:

- `pkcs.DefaultMaxKDFIterations` (2,000,000) bounds PBES1/PBKDF2 iteration counts.
- `pkcs.DefaultMaxScryptMemory` (256 MiB) bounds the estimated peak scrypt memory usage `128*r*(N+p+2)`, covering the `v`, `b` and `xy` buffers.
- `pkcs.DefaultMaxScryptWork` (2^23, i.e. 8,388,608) bounds the scrypt CPU work factor `N*r*p`. This is checked independently of memory so that a large `p` with a small `r` cannot exhaust CPU while staying within the memory limit.

Use `pkcs.SetKDFLimits` and `pkcs.GetKDFLimits` to adjust the limits, for example to accept legacy files that use more expensive parameters. All limits must be positive; otherwise `pkcs.SetKDFLimits` returns `pkcs.ErrInvalidKDFLimits`. The RFC 7914 scrypt test vector uses `N=1048576`, `r=8`, `p=1`, whose work factor is exactly 2^23 and which requires raising `MaxScryptMemory` above 1 GiB. The limits apply when deriving keys from decoded parameters; encryption options (`PBKDF2Opts`/`ScryptOpts`) are not checked, so lowering the limits below the parameters used for encryption can make existing files undecryptable under those limits.

## Credits
This is a fork of [youmark/pkcs8](https://github.com/youmark/pkcs8), and we added support for ShangMi.

