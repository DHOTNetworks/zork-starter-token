# Full Functionality ERC-20 Token Suite (`examples/token_suite/`)

A modular, production-grade ERC-20 token suite written in **Zork v0.3** following the multi-file convention of [`examples/dao_suite/`](../dao_suite/). It provides **10 standalone, deployable token archetypes** under `modules/` plus a **unified `FullToken` orchestrator** (`token.zork`) combining all features into a single contract.

## Architecture

| File | Contract | Token Type / Standard | Key Actions & Views |
|---|---|---|---|
| `modules/erc20_core.zork` | `Erc20Core` | Standard ERC-20 | `mint`, `transfer`, `approve`, `increase_allowance`, `decrease_allowance`, `transfer_from`, `balance_of`, `allowance_of`, `get_total_supply` |
| `modules/capped.zork` | `CappedToken` | ERC20Capped | Immutable `max_supply` cap enforced at `mint_capped`, `transfer_capped`, `remaining_supply`, `get_max_supply` |
| `modules/pausable.zork` | `PausableToken` | ERC20Pausable + 2-Step Access | `propose_owner`, `accept_owner`, `rotate_guardian`, `pause`, `unpause`, `transfer_when_live`, `is_paused` |
| `modules/burnable.zork` | `BurnableToken` | ERC20Burnable | `mint`, `approve`, `burn`, `burn_from` (allowance-checked), `total_burned` tracking, `get_total_burned` |
| `modules/roles.zork` | `AccessToken` | Role-Based / Compliance | `add_minter`, `remove_minter`, `blacklist`, `unblacklist`, `freeze`, `unfreeze`, `role_mint`, `safe_transfer`, `is_minter`, `is_blacklisted`, `is_frozen` |
| `modules/taxable.zork` | `TaxableToken` | Fee-on-Transfer / Deflationary | `helper calc_bps`, `set_fees` (bounded), `set_treasury`, `set_exempt`, `taxed_transfer` (net + treasury fee + burn), `exempt_transfer`, `get_fees_collected` |
| `modules/snapshot.zork` | `SnapshotToken` | ERC20Snapshot | `take_snapshot`, `record_balance_snapshot`, `current_snapshot_id`, `get_supply_at`, `get_balance_at` |
| `modules/votes.zork` | `VotesToken` | ERC20Votes (Governance) | `mint`, `delegate_votes`, `undelegate_votes`, `transfer_votes`, `get_votes`, `get_delegate` (exact `delegated_amount` conservation, no phantom votes) |
| `modules/permit.zork` | `PermitToken` | EIP-2612-style Permit & Nonces | `permit` (deadline + nonce replay protection, caller-authorized), `invalidate_nonce`, `get_nonce`, `allowance_of` |
| `modules/timelock_vesting.zork` | `VestingToken` | Automated Vesting | `set_schedule` (admin-only), `fund_pool`, `release_vested` (`automated every`), `revoke_schedule` (admin-only), `get_released`, `balance_of` |
| `token.zork` | `FullToken` | Unified Full-Feature ERC-20 | Imports `std::{token,access,math,vesting}` + all 10 `modules::*` — 34 actions, 18 views, 4 Z3-proved invariants, 14,948 bytes raw EVM bytecode |

## Quick Commands

Run from `/Users/karan/zork`:

```bash
# 1. Static check & Z3 formal verification on all 11 contracts
for f in examples/token_suite/modules/*.zork examples/token_suite/token.zork; do
  ./target/debug/zorkc check "$f"
  ./target/debug/zorkc verify "$f"
done

# 2. Build EVM (Shanghai + Cancun EIP-1153) & Solana (.ll, .idl.json, .rs, SBPF v3 .so)
for f in examples/token_suite/modules/*.zork examples/token_suite/token.zork; do
  ./target/debug/zorkc build "$f" --target all -o out/token_suite
  ./target/debug/zorkc build "$f" --target evm --evm-version cancun -o out/token_suite_cancun
  ./target/debug/zorkc build "$f" --target solana --emit-sbf -o out/token_suite_sbf
done

# 3. Live EVM Anvil test suite (all 4 variants + all 10 standalone sub-modules)
python3 examples/token_suite/test_live_anvil.py

# 4. Live Solana Agave 4.4.2 test suite (.ll SBPF v3 .so & .rs cargo-build-sbf .so)
python3 examples/token_suite/test_live_solana.py
```

## Verification Summary

- **`zorkc check`**: **11/11 PASS** (`FullToken`: 25 entities, 1 resource, 34 actions, 4 invariants).
- **`zorkc verify` (Z3)**: **11/11 VERIFIED** (`FullToken`: `4 invariants proved with Z3`).
- **`solc --strict-assembly --optimize --bin`**: **22/22 PASS** (Shanghai & Cancun `.yul` for all 11 contracts).
- **Standalone LLVM IR → SBPF v3 (`.ll` → `.so`)**: **11/11** built with **0 undefined symbols** (`llvm-nm -u`).
- **Live Anvil (`examples/token_suite/test_live_anvil.py`)**: **684/684 PASS, 0 FAIL**
  - Native `zorkc` asm Shanghai (`fulltoken.bin`): **115/115 PASS**
  - Native `zorkc` asm Cancun EIP-1153 (`fulltoken.bin`): **115/115 PASS**
  - `solc`-compiled Yul Shanghai (`fulltoken.yul`): **115/115 PASS**
  - `solc`-compiled Yul Cancun EIP-1153 (`fulltoken.yul`): **115/115 PASS**
  - All 10 standalone sub-modules: **10/10 deployed** + **214/214 per-action runtime checks PASS** (107 native `.bin` + 107 `solc` `.yul`)
- **Live `solana-test-validator` Agave 4.4.2 (`examples/token_suite/test_live_solana.py`)**: **170/170 PASS, 0 FAIL**
  - `FullToken` standalone `.ll` SBPF v3 `.so`: **85/85 PASS** (core + `taxed_transfer`/`set_fees`, `exempt_transfer`, `record_balance_snapshot`/`get_supply_at`/`get_balance_at`, `permit`/`invalidate_nonce`, `blacklist`/`freeze`, `delegate_votes`/`undelegate_votes`, `release_vested` pre-interval, post-interval with `interval=2s`, and post-revoke rejection)
  - `FullToken` `cargo-build-sbf` `.rs` `.so`: **85/85 PASS** (core + `taxed_transfer`/`set_fees`, `exempt_transfer`, `record_balance_snapshot`/`get_supply_at`/`get_balance_at`, `permit`/`invalidate_nonce`, `blacklist`/`freeze`, `delegate_votes`/`undelegate_votes`, `release_vested` pre-interval, post-interval with `interval=2s`, and post-revoke rejection)

## Notes & Limitations

- `permit` enforces deadline (`deadline >= timestamp`) and nonce replay protection (`invalidate_nonce` included) with `by token_owner` caller authorization because Zork v0.3 does not yet expose a built-in `ecrecover` / Ed25519 signature-recovery primitive.
- `voting_power` maintains exact conservation (`sum(voting_power) == total_supply`) by tracking `has_delegate` and `delegated_amount`; accounts with an active delegation must call `undelegate_votes` before transferring or burning their delegated balance.
