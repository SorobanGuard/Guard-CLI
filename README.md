# soroban-guard

Static analysis checks for Soroban smart contracts.

## Usage

```
soroban-guard scan <PATH>
soroban-guard storage-diff <OLD> <NEW> [--json]
```

### `storage-diff <OLD> <NEW>`

Compares two source trees and reports storage layout changes that can break a
contract upgrade (`update_current_contract_wasm` swaps the code but keeps the
stored data). It parses both trees and compares:

- `#[contracttype]` enums used as keys: added, removed and renamed variants,
  and changed payload types;
- `#[contracttype]` structs and enums used as values: added, removed or
  retyped fields;
- `symbol_short!` / `Symbol::new` keys;
- the storage tier used for each key.

Each change is classed as **breaking**, **needs review** or **safe** (a new,
unused key). The command exits with code 1 when anything is breaking, so it can
gate a release. Pass `--json` for machine-readable output. Output names the
file and line on both sides of the comparison.

#### What cannot be detected statically

`storage-diff` is a static analysis. It cannot see keys that are built at
runtime (for example keys assembled from user input, computed `Symbol` values,
`Bytes`/`Vec` keys, or keys derived from hashing), nor can it follow values
whose type is only known through generics or macros it does not expand. Such
keys and values must be reviewed manually.
