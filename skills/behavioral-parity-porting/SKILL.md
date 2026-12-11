---
name: behavioral-parity-porting
description: Preserve externally observable behavior when adapting or porting code between languages or platforms.
---
# Behavioral parity porting

Inspired by rust-anything and general cross-language engineering practices; not a directive to rewrite existing code.

1. Identify the source behavior and public contract before translating.
2. Create golden fixtures for valid, invalid, boundary and failure inputs.
3. Preserve encoding, ordering, numeric precision, error semantics and compatibility.
4. Compare source and port outputs with differential tests.
5. For cryptography, licensing, signatures or authorization, require a dedicated security review and independent test vectors.
6. Do not replace Swift, JavaScript or Rust components merely to use a new tool; port only when explicitly requested and justified by measured benefit.
