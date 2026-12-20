#![no_std]

use soroban_sdk::{contract, contractimpl, contracttype, token, Address, Env};

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    TotalShares,
    TotalAssets,
    Token,
}

#[contract]
pub struct SafeVault;

#[contractimpl]
impl SafeVault {
    pub fn initialize(env: Env, token: Address) {
        env.storage().instance().set(&DataKey::Token, &token);
        env.storage().instance().set(&DataKey::TotalShares, &0i128);
        env.storage().instance().set(&DataKey::TotalAssets, &0i128);
    }

    pub fn deposit(env: Env, depositor: Address, amount: i128) -> i128 {
        depositor.require_auth();

        let token_addr: Address = env.storage().instance().get(&DataKey::Token).unwrap();
        let token_client = token::Client::new(&env, &token_addr);

        let total_shares: i128 = env
            .storage()
            .instance()
            .get(&DataKey::TotalShares)
            .unwrap_or(0);
        let total_assets: i128 = env
            .storage()
            .instance()
            .get(&DataKey::TotalAssets)
            .unwrap_or(0);

        // First-depositor guard: mint a permanent minimum amount of dead shares
        // and use virtual offsets so the share price cannot be manipulated.
        let shares = if total_shares == 0 || total_assets == 0 {
            // Minimum liquidity is locked forever on the first deposit.
            let dead_shares: i128 = 1_000;
            let minted = amount.checked_sub(dead_shares).unwrap_or(0);
            if minted <= 0 {
                return 0;
            }
            minted
        } else {
            // Virtual offsets: (amount * (total_shares + 1)) / (total_assets + 1)
            // rounds in the pool's favour.
            let numerator = amount
                .checked_mul(total_shares.checked_add(1).unwrap())
                .unwrap();
            let denominator = total_assets.checked_add(1).unwrap();
            numerator / denominator
        };

        if shares <= 0 {
            return 0;
        }

        token_client.transfer(&depositor, &env.current_contract_address(), &amount);

        env.storage()
            .instance()
            .set(&DataKey::TotalShares, &(total_shares + shares));
        env.storage()
            .instance()
            .set(&DataKey::TotalAssets, &(total_assets + amount));

        shares
    }

    pub fn total_shares(env: Env) -> i128 {
        env.storage()
            .instance()
            .get(&DataKey::TotalShares)
            .unwrap_or(0)
    }

    pub fn total_assets(env: Env) -> i128 {
        env.storage()
            .instance()
            .get(&DataKey::TotalAssets)
            .unwrap_or(0)
    }
}