#![no_std]
use soroban_sdk::{contract, contractimpl, Env};

#[contract]
pub struct PanicVulnerable;

#[contractimpl]
impl PanicVulnerable {
    /// Uses unwrap() — should trigger `panic-in-contract` (Medium).
    pub fn get_value(_env: Env) -> u32 {
        Some(7u32).unwrap() // ❌ panics with an unhelpful error
    }

    /// Indexes an array with an attacker-influenced index — should trigger
    /// `panic-in-contract` (Medium) for the `Expr::Index` out-of-bounds panic.
    pub fn get_indexed(_env: Env, a: u32) -> u32 {
        let arr = [1u32, 2, 3];
        arr[a as usize] // ❌ panics on out-of-bounds index
    }
}