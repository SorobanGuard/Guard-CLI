#![no_std]
use soroban_sdk::{contract, contractimpl, contracttype, token, Address, Env};

#[contracttype]
pub enum DataKey {
    TotalShares,
    TotalAssets,
}

#[contract]
pub struct Vault;

#[contractimpl]
impl Vault {
    pub fn deposit(env: Env, depositor: Address, amount: i128) -> i128 {
        depositor.require_auth();

        let total_shares: i128 = env
            .storage()
            .persistent()
            .get(&DataKey::TotalShares)
            .unwrap_or(0);
        let total_assets: i128 = env
            .storage()
            .persistent()
            .get(&DataKey::TotalAssets)
            .unwrap_or(0);

        let shares = amount * total_shares / total_assets;

        env.storage()
            .persistent()
            .set(&DataKey::TotalShares, &(total_shares + shares));
        env.storage()
            .persistent()
            .set(&DataKey::TotalAssets, &(total_assets + amount));

        shares
    }

    pub fn deposit_from_token(env: Env, depositor: Address, token: Address, amount: i128) -> i128 {
        depositor.require_auth();

        let total_shares: i128 = env
            .storage()
            .persistent()
            .get(&DataKey::TotalShares)
            .unwrap_or(0);
        let total_assets = token::Client::new(&env, &token).balance(&env.current_contract_address());

        let shares = amount * total_shares / total_assets;

        env.storage()
            .persistent()
            .set(&DataKey::TotalShares, &(total_shares + shares));

        shares
    }
}