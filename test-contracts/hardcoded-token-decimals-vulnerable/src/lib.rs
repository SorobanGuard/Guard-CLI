#![no_std]

use soroban_sdk::{contract, contractimpl, token, Address, Env};

#[contract]
pub struct HardcodedTokenDecimalsVulnerable;

#[contractimpl]
impl HardcodedTokenDecimalsVulnerable {
    /// Swap `amount_in` of `token_in` for `token_out` assuming both tokens
    /// use 7 decimals (Stellar asset convention). This breaks for SEP-41
    /// tokens with 6 or 18 decimals.
    pub fn swap(
        env: Env,
        token_in: Address,
        token_out: Address,
        amount_in: i128,
    ) -> i128 {
        let in_client = token::Client::new(&env, &token_in);
        let out_client = token::Client::new(&env, &token_out);

        // Scale the input amount to a 7-decimal base unit.
        let scaled_in = amount_in * 10_i128.pow(7);

        // Assume a 1:1 price and convert back down.
        let amount_out = scaled_in / 10_000_000;

        in_client.transfer(
            &env.current_contract_address(),
            &env.current_contract_address(),
            &amount_in,
        );
        out_client.transfer(
            &env.current_contract_address(),
            &env.current_contract_address(),
            &amount_out,
        );

        amount_out
    }

    /// Compute a fee on `amount` assuming 7 decimals.
    pub fn fee(env: Env, token: Address, amount: i128) -> i128 {
        let client = token::Client::new(&env, &token);
        let _ = client.balance(&env.current_contract_address());

        // 0.3% fee expressed against a hardcoded 7-decimal scale.
        let fee = (amount * 10_i128.pow(7)) / 10_000_000 * 3 / 1000;
        fee
    }
}