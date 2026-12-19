# Rustls test fixtures

The crates.io package for rustls 0.23.46 excludes `src/testdata`, and its library tests also
include files from the repository's `test-ca` directory. These files are copied into the temporary
crate only by `cargo xtask test-vendor rustls`; they are not part of the vendored library.

Source: rustls `v/0.23.46` (`f04804fa13341a9b1dc02b5d1dd8a746f2c4b7fb`), `rustls/src/testdata/`
and the `test-ca/` files referenced by that version's library tests.
