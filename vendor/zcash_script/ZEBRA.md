# Zebra's `zcash_script` patch

This directory contains the source and manifests from crates.io's `zcash_script`
0.6.1 archive (SHA-256
`6944ad759dda9a90e8f004cd9cc52987c563d176b9fd80d1c93cace3bf775eda`),
plus `LICENSE` from [upstream revision `d731ed57`][source].

The patch adds `Flags::SigHashAllOnly` and `Error::SigHashNotAll` in
`src/interpreter.rs`, and checks the flag at the signature opcodes in
`src/opcode/mod.rs`. This implements ZIP 248's transparent variant 0 rule. The
checks inspect raw signature stack items before DER parsing and before multisig
key matching can skip any candidates. With the flag unset, script behavior is
unchanged.

Replace this local patch once the workspace can use a release that enforces the
same rule. The `zebra-script` interpreter tests cover the required semantics.

[source]: https://github.com/ZcashFoundation/zcash_script/tree/d731ed57ebd74928d084912fb2e0f3ca5ee731b6
