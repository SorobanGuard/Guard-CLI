# Vendored schemas

| File | Source | Used by |
| ---- | ------ | ------- |
| `sarif-2.1.0.json` | [`oasis-tcs/sarif-spec`](https://github.com/oasis-tcs/sarif-spec/blob/a560296ca8c921f3bdb8d4a8db57ab83dae968a7/sarif-2.1/schema/sarif-schema-2.1.0.json) at `a560296`, unmodified | `tests/sarif_schema.rs` |

The SARIF 2.1.0 schema is part of the OASIS SARIF standard, Copyright © OASIS Open, published under the [OASIS IPR Policy](https://www.oasis-open.org/policies-guidelines/ipr/) (RF on RAND mode). It's copied here unchanged so the tests run offline; `soroban-guard` itself never reads it.

To update it, download the file from the link above (bump the commit) and run `cargo test -p soroban-guard-cli --test sarif_schema`.
