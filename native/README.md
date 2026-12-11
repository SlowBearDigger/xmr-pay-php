# Build the separate native receiver

This local edition requires 64-bit PHP with the matching development headers,
a Linux C compiler, CMake, Boost preprocessor headers and libsodium development
files. The original PHP/GMP package has its own installation path.

Use Monero commit `d80596ad18110390b6ca97a77e29aba36f4644c9` from
[the beta tree](https://github.com/seraphis-migration/monero/tree/d80596ad18110390b6ca97a77e29aba36f4644c9)
and its [mx25519 submodule](https://github.com/tevador/mx25519/tree/420ccc2f5012ee1f8e02c1976e89620e1b0959f6).
Set the paths for the application installation:

```sh
export MONERO_SOURCE=/path/to/monero
export MX25519_SOURCE="$MONERO_SOURCE/external/mx25519"
export MX25519_LIB="$PWD/build/mx25519"
cmake -S "$MX25519_SOURCE" -B "$MX25519_LIB" -DCMAKE_BUILD_TYPE=Release
cmake --build "$MX25519_LIB" --target mx25519
native/build.sh "$PWD/build/xmrpay_receiver.so"
LD_LIBRARY_PATH="$MX25519_LIB" php -d "extension=$PWD/build/xmrpay_receiver.so" --ri xmrpay_receiver
```

Configure the application PHP process to load the extension and locate the
shared library. Rebuild the extension on PHP ABI changes. An interface-compatible
libmx25519 can be substituted through the dynamic loader. The PHP extension
exposes raw byte operations. The scanner enforces protocol-specific subgroup,
identity and ownership rules before crediting a payment.

The Monero source files retain their BSD notices. The extension links mx25519
under its original LGPLv3 and the system libsodium under ISC. Keep the bundled
source archive, notices and library licenses with a copy of the laboratory
binaries. The project MIT license applies to original project work. The
older PHP port retains its own provenance record.

This change moves receiver curve arithmetic into the native libraries.
Public-point validation, amounts, application control flow and PHP hashing
remain outside those primitives. The timing characteristics of the complete
payment process depend on more than the scalar multiplication implementation.
