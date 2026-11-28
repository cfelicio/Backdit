# HPKE reference fixture

The JSON is the Base-mode X25519/HKDF-SHA256/ChaCha20-Poly1305 vector, sequence
zero, from the CFRG HPKE vector set at commit
`5f503c564da00b0687b3de75f1dfbdfc4079ad31`:
https://github.com/cfrg/draft-irtf-cfrg-hpke/blob/5f503c564da00b0687b3de75f1dfbdfc4079ad31/test-vectors.json

Extracted from the identical `origrfc-5f503c5.json` reference included in the
checksum-verified hpke0.14.1 archive. Expected keys, encapsulation and ciphertext
are fixed external bytes; tests do not generate expectations using Backdit code.
These are public test keys, never production credentials.
