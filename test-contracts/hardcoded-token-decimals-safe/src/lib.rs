[package]
name = "hardcoded-token-decimals-safe"
version = "0.1.0"
edition = "2021"
publish = false

[lib]
crate-type = ["cdylib", "rlib"]

[dependencies]
soroban-sdk = { workspace = true }

[dev-dependencies]
soroban-sdk = { workspace = true, features = ["testutils"] }
```

```rust
#![no_std]

use soroban_sdk::{contract, contractimpl, token::TokenClient, Address, Env};

#[contract]
pub struct TokenScalingContract;

#[contractimpl]
impl TokenScalingContract {
    /// Convert an amount of a token into its smallest unit by scaling with the
    /// token's declared `decimals()`, rather than assuming a fixed precision.
    pub fn to_base_units(env: Env, token: Address, amount: i128) -> i128 {
        let client = TokenClient::new(&env, &token);
        let decimals = client.decimals();
        amount * 10_i128.pow(decimals)
    }

    /// Convert a base-unit amount back into whole tokens using the token's
    /// declared `decimals()`.
    pub fn from_base_units(env: Env, token: Address, amount: i128) -> i128 {
        let client = TokenClient::new(&env, &token);
        let decimals = client.decimals();
        amount / 10_i128.pow(decimals)
    }

    /// Compute a fee in base units for a token, scaling the fee rate with the
    /// token's declared `decimals()`.
    pub fn fee_amount(env: Env, token: Address, amount: i128, fee_bps: i128) -> i128 {
        let client = TokenClient::new(&env, &token);
        let decimals = client.decimals();
        let scale = 10_i128.pow(decimals);
        (amount * fee_bps * scale) / 10_000
    }
}