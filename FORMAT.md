# stego file format

stego appends its data after the last byte of a carrier file. The carrier is
not changed, so it still opens as before. This document describes that
appended data, byte for byte, so that other programs can read and write it.

stego 2.0 writes **version 2**. It reads versions 1 and 2.

All integers are unsigned. Version 2 is little-endian, except the chunk counter in the nonce, which is big-endian.

## Finding the data

Readers look for the **last** occurrence of the 9-byte marker `STEG0DATA`
(`53 54 45 47 30 44 41 54 41`, with a zero, not the letter O) in the file.
The byte after it is the version. Everything before the marker is the
original carrier.

The marker makes stego files easy to detect (`stego scan`). This is
deliberate: stego provides encryption, not invisibility.

## Version 2

```
offset  size  field
     0     9  marker            "STEG0DATA"
     9     1  version           2
    10     1  kdf               1 = Argon2id (other values are refused)
    11     4  kdf_memory_kib    Argon2id memory in KiB (stego writes 65536)
    15     1  kdf_passes        Argon2id iterations (stego writes 3)
    16     1  kdf_lanes         Argon2id parallelism (stego writes 4)
    17    16  salt              random
    33     1  chunk_size_log2   16 (64 KiB chunks; other values are refused)
    34     8  payload_len       length of the payload in bytes
    42     …  payload           payload_len bytes, which must end the file
```

The **header** is bytes 0–41.

### Key

```
key = Argon2id(password = UTF-8(NFC(password)), salt,
               memory = kdf_memory_kib, passes = kdf_passes,
               lanes = kdf_lanes, length = 32)            (Argon2 version 0x13)
```

The password is Unicode NFC-normalised first, so the same password typed on
different systems gives the same key.

Before deriving a key, a reader must check that the settings are within its
limits, so that a hostile file cannot make it allocate huge amounts of
memory. stego accepts memory from 8 KiB to 1 GiB, passes 1–16 and lanes 1–16,
with memory at least 8 KiB per lane. Anything else is refused as unsupported.
A reader may use tighter limits.

### Payload

The plaintext is cut into chunks of 65,536 bytes. The last chunk holds what
remains: 1 to 65,536 bytes, or 0 bytes only when the whole plaintext is
empty. Each chunk is encrypted with AES-256-GCM:

```
nonce_i      = uint88_big_endian(i) ‖ (0x01 if chunk i is the last, else 0x00)
ciphertext_i = AES-256-GCM(key, nonce_i, plaintext_i, additional data = header)
payload      = ciphertext_0 ‖ ciphertext_1 ‖ … ‖ ciphertext_last
```

Each ciphertext is its plaintext followed by the 16-byte GCM tag (the usual
`ciphertext ‖ tag` layout). This is the STREAM
construction that age also uses. The key is unique to the file, because the
salt is random, so a counter is a safe nonce.

Only the appended data is protected. The carrier bytes before the marker
are not authenticated: they are whatever file was chosen as the carrier.

Because the header is the additional data for every chunk, changing any
header field makes every chunk fail. Because the nonce carries the chunk's
position and whether it is the last, reordered, repeated, dropped or added
chunks fail too.

### Reading

1. Parse the header. Refuse unknown `kdf` or `chunk_size_log2` values and
   out-of-range settings, before deriving the key.
2. Require `marker offset + 42 + payload_len` to equal the file size.
3. Split the payload into chunks of 65,552 bytes. The last chunk is whatever
   remains, and must be at least 16 bytes. A payload of exactly k × 65,552
   bytes has k full chunks, the last of them marked last.
4. Decrypt the chunks in order. If chunk 0 fails, the password is wrong or the
   file was changed; the two cannot be told apart. A later failure means the
   file is damaged. An empty last chunk after other chunks is invalid.
5. Use nothing until every chunk has been checked.

### Plaintext

```
offset  size      field
     0     1      inner_version   1
     1     2      name_len        uint16
     3  name_len  carrier_name    UTF-8, the carrier's original file name
     …     …      archive         tar.gz; the hidden files are under data/
```

A reader refuses an `inner_version` other than 1, and a `name_len` that runs
past the end of the plaintext.

`carrier_name` comes from the file, so readers must treat it as untrusted:
stego keeps only its last path component, drops control characters and
limits it to 255 bytes before using it as a file name.

## Version 1 (read only)

Written by stego 1.x. Lengths were written in the writing machine's native
byte order. In practice that is little-endian (x86 and ARM), so stego reads
them as little-endian.

```
size  field
   9  marker            "STEG0DATA"
   1  version           1
  32  checksum          SHA-256 of encrypted (no key: detects accidents only)
   2  name_len          uint16
   …  carrier_name      UTF-8, not encrypted
   8  encrypted_len     uint64
   …  encrypted         salt(16) ‖ iv(16) ‖ AES-256-CBC(key, iv, pad(archive))
```

- `key` = PBKDF2-HMAC-SHA256(UTF-8(password), salt, 100,000 iterations, 32 bytes).
  The password is not normalised.
- `pad` is PKCS#7: 1–16 bytes, each equal to the pad length.
- `archive` is the same tar.gz as in version 2.

Version 1 has no authentication. Anyone can change `encrypted` and recompute
the checksum. This, the weak key derivation and the unencrypted name are why
version 2 exists.

## Test vectors

The test vectors use password `correct horse battery staple`, salt
`000102030405060708090a0b0c0d0e0f`, and the default settings: 65536 KiB,
3 passes, 4 lanes. They were made by a separate implementation (argon2-cffi
and pyca/cryptography, without stego's code) and are checked in
`tests/test_format.py`.

**Key**

```
853b272a44db1421c02962669a55eb0994f3cab385ed1c4c79253eee19bab49e
```

**Vector 1: one chunk.** carrier_name `photo.jpg`, archive bytes
`hello stego v2\n` (not a real tar.gz; this vector checks the encryption
layer). Plaintext:

```
01090070686f746f2e6a706768656c6c6f20737465676f2076320a
```

Header and payload (85 bytes):

```
5354454730444154410201000001000304000102030405060708090a0b0c0d0e0f102b00000000000000
c263e3efa4cbcf176ba93d455dd4eae39bfd8a617e150141d38a02ca2e31d21c7e8d6c4066e11e4b9921dd
```

**Vector 2: two chunks.** carrier_name `photo.jpg`, archive = 65,636 bytes
where byte i is `i mod 251`. Plaintext is 65,648 bytes, and header and
payload are 65,722 bytes with SHA-256:

```
ad432c7e34ee2de271672b4467dadd1f9f8df87591acd71db55eaaf2dd572371
```

**NFC.** The passwords `café` written as U+00E9 and as `e` + U+0301 give the
same key with the salt above:

```
4caea402ab0c9e0590cdef1a1cb2c5b1533a95bbb5a407adb52df872f57d7a49
```
