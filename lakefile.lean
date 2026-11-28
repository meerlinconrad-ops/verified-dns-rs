import Lake
open Lake DSL

package "verified-dns-rs" where
  leanOptions := #[
    ⟨`pp.unicode.fun, true⟩
  ]

lean_lib VerifiedDns where
  srcDir := "src"
