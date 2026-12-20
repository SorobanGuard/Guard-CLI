[package]
name = "no-withdraw-path-safe"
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

use soroban_sdk::{contract, contractimpl, token, Address, Env};

#[contract]
pub struct Vault;

#[contractimpl]
impl Vault {
    /// Accepts tokens into the contract's own address.
    pub fn deposit(env: Env, from: Address, token: Address, amount: i128) {
        from.require_auth();
        let client = token::Client::new(&env, &token);
        client.transfer(&from, &env.current_contract_address(), &amount);
    }

    /// Sends tokens out of the contract's own address.
    pub fn withdraw(env: Env, to: Address, token: Address, amount: i128) {
        let client = token::Client::new(&env, &token);
        client.transfer(&env.current_contract_address(), &to, &amount);
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use soroban_sdk::testutils::Address as _;
    use soroban_sdk::token::{StellarAssetClient, TokenClient};
    use soroban_sdk::{Env, String};

    #[test]
    fn deposit_then_withdraw() {
        let env = Env::default();
        env.mock_all_auths();

        let contract_id = env.register(Vault, ());
        let client = VaultClient::new(&env, &contract_id);

        let admin = Address::generate(&env);
        let user = Address::generate(&env);
        let recipient = Address::generate(&env);

        let token_id = env.register_stellar_asset_contract_v2(admin.clone()).address();
        let asset_admin = StellarAssetClient::new(&env, &token_id);
        asset_admin.mint(&user, &1_000);

        client.deposit(&user, &token_id, &400);
        assert_eq!(TokenClient::new(&env, &token_id).balance(&contract_id), 400);

        client.withdraw(&recipient, &token_id, &250);
        assert_eq!(TokenClient::new(&env, &token_id).balance(&contract_id), 150);
        assert_eq!(TokenClient::new(&env, &token_id).balance(&recipient), 250);
    }
}