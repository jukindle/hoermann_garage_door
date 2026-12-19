# micro-ecc, vendored

Unmodified files from <https://github.com/kmackay/micro-ecc>, tag `v1.2`,
commit `541b3a78026420a3e369c4c9281c396b5e531113` (2024-11-13).

Left out: the AVR assembly, tests, examples and build scripts.

Why a copy and not a `lib_deps` entry: this code decides whether the garage
door moves. The build must not fetch it from the network, and the exact source
must be in the repository. `v1.2` is the long-standing code base; the releases
after it (v2.x, from late 2026) are a large rewrite and are deliberately not used.

Only signature verification on secp256r1 (NIST P-256) is used by the firmware.
Signing is used by the host tests only. The other curves are compiled out in
`library.json`.

To check the copy: `git clone` the repository, `git checkout 541b3a7`, and
`diff` the files listed here against it.
