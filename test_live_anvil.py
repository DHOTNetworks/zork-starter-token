#!/usr/bin/env python3
"""
Live Anvil deployment, functional, and adversarial security test suite for FullToken.
Deploys and tests ALL 4 EVM compiler targets:
  1) Native zorkc asm Shanghai (out/token_suite/fulltoken.bin)
  2) Native zorkc asm Cancun EIP-1153 (out/token_suite_cancun/fulltoken.bin)
  3) solc-compiled Yul Shanghai (out/token_suite/fulltoken.yul)
  4) solc-compiled Yul Cancun EIP-1153 (out/token_suite_cancun/fulltoken.yul)
Plus deploys all 10 standalone token sub-modules (native .bin + solc .yul).
"""

import json
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path("/Users/karan/zork")
FOUNDRY = Path.home() / ".foundry" / "bin"
ANVIL = str(FOUNDRY / "anvil")
CAST = str(FOUNDRY / "cast")
SOLC = "solc"
PORT = 18547
RPC = f"http://127.0.0.1:{PORT}"

DEPLOYER = ("0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266", "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80")
OWNER    = ("0x70997970C51812dc3A010C7d01b50e0d17dc79C8", "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d")
GUARDIAN = ("0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC", "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a")
TREASURY = ("0x90F79bf6EB2c4f870365E785982E1f101E93b906", "0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6")
ALICE    = ("0x15d34AAf54267DB7D7c367839AAf71A00a2C6A65", "0x47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a")
BOB      = ("0x9965507D1a55bcC2695C58ba16FB37d819B0A4dc", "0x8b3a350cf5c34c9194ca85829a2df0ec3153be0318b5e2d3348e872092edffba")
MINTER   = ("0x976EA74026E726554dB657fA54763abd0C3a0aa9", "0x92db14e403b83dfe3df233f83dfa3a0d7096f21ca9b0d6d6b8d88b2b4ec1564e")
ATTACKER = ("0xa0Ee7A142d267C1f36714E4a8F75612F20a79720", "0x2a871d0798f97d79848a013d4936a73bf4cc922c825d33c1cf7073dff6d409c6")

ZERO_ADDR = "0x" + "00" * 20
CFG_ID = "0x" + "00" * 32
LEDGER_ID = "0x" + "00" * 32
SCHED_ID = "0x" + "00" * 31 + "01"


def run(cmd, check=True):
    return subprocess.run(cmd, capture_output=True, text=True, check=check)


def rpc_call(method, params):
    payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = urllib.request.Request(RPC, data=payload, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req) as resp:
        return json.loads(resp.read().decode())


def block_timestamp():
    r = run([CAST, "block", "latest", "--rpc-url", RPC, "--field", "timestamp"])
    val = r.stdout.strip()
    return int(val, 16) if val.startswith("0x") else int(val)


def abi_encode(sig, *args):
    r = run([CAST, "abi-encode", sig, *[str(a) for a in args]])
    return r.stdout.strip()[2:]


def deploy_hex(bytecode_hex, ctor_args_hex="", sender=DEPLOYER):
    data = bytecode_hex.strip()
    if data.startswith("0x"):
        data = data[2:]
    data = "0x" + data + ctor_args_hex
    r = run([CAST, "send", "--rpc-url", RPC, "--private-key", sender[1], "--create", data, "--json"], check=False)
    if r.returncode != 0:
        return None, r.stderr.strip() or r.stdout.strip()
    j = json.loads(r.stdout)
    status = int(j.get("status", "0x0"), 16)
    if status != 1:
        return None, "reverted"
    return j.get("contractAddress"), None


def send_tx_receipt(addr, sig, args, sender=DEPLOYER, value=None):
    cmd = [CAST, "send", "--rpc-url", RPC, "--private-key", sender[1], addr, sig, *[str(a) for a in args], "--json"]
    if value is not None:
        cmd.extend(["--value", str(value)])
    r = run(cmd, check=False)
    if r.returncode != 0:
        return False, None, r.stderr.strip() or r.stdout.strip()
    try:
        j = json.loads(r.stdout)
        return int(j.get("status", "0x0"), 16) == 1, j, ""
    except Exception:
        return False, None, r.stdout.strip()


def send_tx(addr, sig, args, sender=DEPLOYER, value=None):
    ok, _, err = send_tx_receipt(addr, sig, args, sender=sender, value=value)
    return ok, err


def call_u(addr, sig, args=()):
    r = run([CAST, "call", "--rpc-url", RPC, addr, sig, *[str(a) for a in args]])
    raw = r.stdout.strip()
    if raw == "true":
        return 1
    if raw == "false":
        return 0
    if raw.startswith("0x"):
        return int(raw, 16)
    return int(raw.split()[0])


def call_addr(addr, sig, args=()):
    r = run([CAST, "call", "--rpc-url", RPC, addr, sig, *[str(a) for a in args]])
    raw = r.stdout.strip().lower()
    if raw.startswith("0x") and len(raw) == 66:
        return "0x" + raw[26:]
    return raw


def compile_yul(yul_path):
    r = run([SOLC, "--strict-assembly", "--optimize", "--bin", str(yul_path)])
    lines = [l.strip() for l in r.stdout.splitlines() if l.strip()]
    for i, line in enumerate(lines):
        if "Binary representation:" in line and i + 1 < len(lines):
            return lines[i + 1]
    raise RuntimeError(f"Could not extract binary from solc output for {yul_path}")


def test_variant(name, bytecode_hex):
    passed = 0
    failed = 0

    def check(label, cond, detail=""):
        nonlocal passed, failed
        if cond:
            passed += 1
        else:
            failed += 1
            print(f"  [FAIL] {name}: {label} {detail}")

    # 1. Deploy with max_supply=0 or zero addresses must revert
    bad_ctor = abi_encode("f(bytes32,address,address,address,uint128)", CFG_ID, OWNER[0], GUARDIAN[0], TREASURY[0], 0)
    bad_addr, _ = deploy_hex(bytecode_hex, bad_ctor)
    check("deploy max_supply=0 reverts", bad_addr is None)
    for label, ow, gu, tr in [
        ("owner=0", ZERO_ADDR, GUARDIAN[0], TREASURY[0]),
        ("guardian=0", OWNER[0], ZERO_ADDR, TREASURY[0]),
        ("treasury=0", OWNER[0], GUARDIAN[0], ZERO_ADDR),
    ]:
        bc = abi_encode("f(bytes32,address,address,address,uint128)", CFG_ID, ow, gu, tr, 1_000_000)
        ba, _ = deploy_hex(bytecode_hex, bc)
        check(f"deploy {label} reverts", ba is None)

    # 2. Valid deploy
    good_ctor = abi_encode("f(bytes32,address,address,address,uint128)", CFG_ID, OWNER[0], GUARDIAN[0], TREASURY[0], 1_000_000)
    addr, err = deploy_hex(bytecode_hex, good_ctor)
    check("deploy valid succeeds", addr is not None, err or "")
    if not addr:
        return passed, failed

    # 3. Initial state views
    check("init supply == 0", call_u(addr, "get_supply(bytes32)(uint128)", [CFG_ID]) == 0)
    check("init max_supply == 1_000_000", call_u(addr, "get_max_supply(bytes32)(uint128)", [CFG_ID]) == 1_000_000)
    check("init is_paused == false", call_u(addr, "is_paused(bytes32)(bool)", [CFG_ID]) == 0)

    # 4. Mint security & cap
    ok, _ = send_tx(addr, "mint(bytes32,bytes32,address,uint128)", [CFG_ID, LEDGER_ID, ALICE[0], 100], sender=ATTACKER)
    check("mint by attacker reverts", not ok)

    ok, _ = send_tx(addr, "mint(bytes32,bytes32,address,uint128)", [CFG_ID, LEDGER_ID, ALICE[0], 1_000_001], sender=OWNER)
    check("mint over max_supply reverts", not ok)

    ok, _ = send_tx(addr, "mint(bytes32,bytes32,address,uint128)", [CFG_ID, LEDGER_ID, ZERO_ADDR, 100], sender=OWNER)
    check("mint to zero address reverts", not ok)

    ok, err = send_tx(addr, "mint(bytes32,bytes32,address,uint128)", [CFG_ID, LEDGER_ID, ALICE[0], 500_000], sender=OWNER)
    check("mint 500_000 to ALICE succeeds", ok, err)
    check("ALICE balance == 500_000", call_u(addr, "balance_of(bytes32,address)(uint128)", [LEDGER_ID, ALICE[0]]) == 500_000)
    check("supply == 500_000", call_u(addr, "get_supply(bytes32)(uint128)", [CFG_ID]) == 500_000)
    check("ALICE votes == 500_000", call_u(addr, "get_votes(bytes32,address)(uint128)", [LEDGER_ID, ALICE[0]]) == 500_000)

    # 5. Role-based minting
    ok, _ = send_tx(addr, "role_mint(bytes32,bytes32,address,uint128)", [CFG_ID, LEDGER_ID, BOB[0], 100], sender=MINTER)
    check("role_mint before add_minter reverts", not ok)

    ok, err = send_tx(addr, "add_minter(bytes32,bytes32,address)", [CFG_ID, LEDGER_ID, MINTER[0]], sender=OWNER)
    check("add_minter succeeds", ok, err)
    check("is_minter == true", call_u(addr, "is_minter(bytes32,address)(bool)", [LEDGER_ID, MINTER[0]]) == 1)

    ok, err = send_tx(addr, "role_mint(bytes32,bytes32,address,uint128)", [CFG_ID, LEDGER_ID, BOB[0], 200_000], sender=MINTER)
    check("role_mint 200_000 to BOB succeeds", ok, err)
    check("BOB balance == 200_000", call_u(addr, "balance_of(bytes32,address)(uint128)", [LEDGER_ID, BOB[0]]) == 200_000)
    check("supply == 700_000", call_u(addr, "get_supply(bytes32)(uint128)", [CFG_ID]) == 700_000)

    ok, err = send_tx(addr, "remove_minter(bytes32,bytes32,address)", [CFG_ID, LEDGER_ID, MINTER[0]], sender=OWNER)
    check("remove_minter succeeds", ok, err)
    ok, _ = send_tx(addr, "role_mint(bytes32,bytes32,address,uint128)", [CFG_ID, LEDGER_ID, BOB[0], 100], sender=MINTER)
    check("role_mint after remove_minter reverts", not ok)

    # 6. Core ERC20 transfer + approve + increase/decrease + transfer_from
    ok, _ = send_tx(addr, "transfer(bytes32,bytes32,address,uint128)", [CFG_ID, LEDGER_ID, BOB[0], 600_000], sender=ALICE)
    check("transfer over balance reverts", not ok)

    ok, err = send_tx(addr, "transfer(bytes32,bytes32,address,uint128)", [CFG_ID, LEDGER_ID, BOB[0], 100_000], sender=ALICE)
    check("transfer 100_000 ALICE->BOB succeeds", ok, err)
    check("ALICE == 400_000", call_u(addr, "balance_of(bytes32,address)(uint128)", [LEDGER_ID, ALICE[0]]) == 400_000)
    check("BOB == 300_000", call_u(addr, "balance_of(bytes32,address)(uint128)", [LEDGER_ID, BOB[0]]) == 300_000)

    ok, err = send_tx(addr, "approve(bytes32,bytes32,address,uint128)", [CFG_ID, LEDGER_ID, MINTER[0], 50_000], sender=ALICE)
    check("approve 50_000 succeeds", ok, err)
    ok, err = send_tx(addr, "increase_allowance(bytes32,bytes32,address,uint128)", [CFG_ID, LEDGER_ID, MINTER[0], 10_000], sender=ALICE)
    check("increase_allowance +10_000 succeeds", ok, err)
    ok, err = send_tx(addr, "decrease_allowance(bytes32,bytes32,address,uint128)", [CFG_ID, LEDGER_ID, MINTER[0], 20_000], sender=ALICE)
    check("decrease_allowance -20_000 succeeds", ok, err)
    check("allowance == 40_000", call_u(addr, "allowance_of(bytes32,address,address)(uint128)", [LEDGER_ID, ALICE[0], MINTER[0]]) == 40_000)

    ok, _ = send_tx(addr, "transfer_from(bytes32,bytes32,address,address,uint128)", [CFG_ID, LEDGER_ID, ALICE[0], BOB[0], 50_000], sender=MINTER)
    check("transfer_from over allowance reverts", not ok)

    ok, err = send_tx(addr, "transfer_from(bytes32,bytes32,address,address,uint128)", [CFG_ID, LEDGER_ID, ALICE[0], BOB[0], 25_000], sender=MINTER)
    check("transfer_from 25_000 succeeds", ok, err)
    check("allowance == 15_000", call_u(addr, "allowance_of(bytes32,address,address)(uint128)", [LEDGER_ID, ALICE[0], MINTER[0]]) == 15_000)
    check("ALICE == 375_000", call_u(addr, "balance_of(bytes32,address)(uint128)", [LEDGER_ID, ALICE[0]]) == 375_000)
    check("BOB == 325_000", call_u(addr, "balance_of(bytes32,address)(uint128)", [LEDGER_ID, BOB[0]]) == 325_000)

    # 7. Burn & burn_from
    ok, err = send_tx(addr, "burn(bytes32,bytes32,uint128)", [CFG_ID, LEDGER_ID, 25_000], sender=BOB)
    check("burn 25_000 by BOB succeeds", ok, err)
    check("BOB == 300_000", call_u(addr, "balance_of(bytes32,address)(uint128)", [LEDGER_ID, BOB[0]]) == 300_000)
    check("total_burned == 25_000", call_u(addr, "get_burned(bytes32)(uint128)", [CFG_ID]) == 25_000)
    check("supply == 675_000", call_u(addr, "get_supply(bytes32)(uint128)", [CFG_ID]) == 675_000)

    ok, err = send_tx(addr, "burn_from(bytes32,bytes32,address,uint128)", [CFG_ID, LEDGER_ID, ALICE[0], 5_000], sender=MINTER)
    check("burn_from 5_000 succeeds", ok, err)
    check("ALICE == 370_000", call_u(addr, "balance_of(bytes32,address)(uint128)", [LEDGER_ID, ALICE[0]]) == 370_000)
    check("total_burned == 30_000", call_u(addr, "get_burned(bytes32)(uint128)", [CFG_ID]) == 30_000)
    check("supply == 670_000", call_u(addr, "get_supply(bytes32)(uint128)", [CFG_ID]) == 670_000)

    # 8. Taxable transfer (100 bps fee = 1%, 50 bps burn = 0.5%)
    ok, _ = send_tx(addr, "set_fees(bytes32,uint128,uint128)", [CFG_ID, 1001, 50], sender=OWNER)
    check("set_fees transfer_bps > 1000 reverts", not ok)
    ok, _ = send_tx(addr, "set_fees(bytes32,uint128,uint128)", [CFG_ID, 100, 501], sender=OWNER)
    check("set_fees burn_bps > 500 reverts", not ok)

    ok, receipt, err = send_tx_receipt(addr, "taxed_transfer(bytes32,bytes32,address,uint128)", [CFG_ID, LEDGER_ID, BOB[0], 100_000], sender=ALICE)
    check("taxed_transfer 100_000 succeeds", ok, err)
    # Verify emitted TaxedTransfer(from, to, net, fee, burned) event payload == (98500, 1000, 500)
    ev_data = receipt["logs"][0]["data"][2:] if receipt and receipt.get("logs") else ""
    ev_net = int(ev_data[0:64], 16) if len(ev_data) >= 192 else -1
    ev_fee = int(ev_data[64:128], 16) if len(ev_data) >= 192 else -1
    ev_burn = int(ev_data[128:192], 16) if len(ev_data) >= 192 else -1
    check("TaxedTransfer event net==98_500", ev_net == 98_500, f"got {ev_net}")
    check("TaxedTransfer event fee==1_000", ev_fee == 1_000, f"got {ev_fee}")
    check("TaxedTransfer event burn==500", ev_burn == 500, f"got {ev_burn}")
    # fee = 1000, burn = 500, net = 98500
    check("ALICE == 270_000", call_u(addr, "balance_of(bytes32,address)(uint128)", [LEDGER_ID, ALICE[0]]) == 270_000)
    check("BOB == 398_500", call_u(addr, "balance_of(bytes32,address)(uint128)", [LEDGER_ID, BOB[0]]) == 398_500)
    check("TREASURY == 1_000", call_u(addr, "balance_of(bytes32,address)(uint128)", [LEDGER_ID, TREASURY[0]]) == 1_000)
    check("fees_collected == 1_000", call_u(addr, "get_fees_collected(bytes32)(uint128)", [CFG_ID]) == 1_000)
    check("total_burned == 30_500", call_u(addr, "get_burned(bytes32)(uint128)", [CFG_ID]) == 30_500)
    check("supply == 669_500", call_u(addr, "get_supply(bytes32)(uint128)", [CFG_ID]) == 669_500)

    # 8b. Exempt transfer (zero fee, zero burn)
    ok, _ = send_tx(addr, "exempt_transfer(bytes32,bytes32,address,uint128)", [CFG_ID, LEDGER_ID, BOB[0], 1_000], sender=ALICE)
    check("exempt_transfer before set_exempt reverts", not ok)
    ok, err = send_tx(addr, "set_exempt(bytes32,bytes32,address,bool)", [CFG_ID, LEDGER_ID, ALICE[0], "true"], sender=OWNER)
    check("set_exempt ALICE=true succeeds", ok, err)
    ok, err = send_tx(addr, "exempt_transfer(bytes32,bytes32,address,uint128)", [CFG_ID, LEDGER_ID, BOB[0], 1_000], sender=ALICE)
    check("exempt_transfer 1_000 succeeds", ok, err)
    ok, err = send_tx(addr, "transfer(bytes32,bytes32,address,uint128)", [CFG_ID, LEDGER_ID, ALICE[0], 1_000], sender=BOB)
    check("round-trip transfer 1_000 BOB->ALICE succeeds", ok, err)
    check("supply still == 669_500", call_u(addr, "get_supply(bytes32)(uint128)", [CFG_ID]) == 669_500)

    # 9. Snapshots (record before further changes)
    ok, err = send_tx(addr, "take_snapshot(bytes32,bytes32)", [CFG_ID, LEDGER_ID], sender=OWNER)
    check("take_snapshot succeeds", ok, err)
    check("snap_id == 1", call_u(addr, "get_snapshot_id(bytes32)(uint64)", [CFG_ID]) == 1)
    ok, err = send_tx(addr, "record_balance_snapshot(bytes32,bytes32,address)", [CFG_ID, LEDGER_ID, ALICE[0]], sender=OWNER)
    check("record_balance_snapshot ALICE succeeds", ok, err)
    check("snap_supply[1] == 669_500", call_u(addr, "get_supply_at(bytes32,uint64)(uint128)", [LEDGER_ID, 1]) == 669_500)
    check("snap_bal[1][ALICE] == 270_000", call_u(addr, "get_balance_at(bytes32,uint64,address)(uint128)", [LEDGER_ID, 1, ALICE[0]]) == 270_000)

    # 10. Blacklist & freeze
    ok, err = send_tx(addr, "blacklist(bytes32,bytes32,address)", [CFG_ID, LEDGER_ID, ATTACKER[0]], sender=GUARDIAN)
    check("blacklist ATTACKER succeeds", ok, err)
    check("is_blacklisted == true", call_u(addr, "is_blacklisted(bytes32,address)(bool)", [LEDGER_ID, ATTACKER[0]]) == 1)
    ok, _ = send_tx(addr, "transfer(bytes32,bytes32,address,uint128)", [CFG_ID, LEDGER_ID, ATTACKER[0], 100], sender=ALICE)
    check("transfer to blacklisted reverts", not ok)
    ok, err = send_tx(addr, "unblacklist(bytes32,bytes32,address)", [CFG_ID, LEDGER_ID, ATTACKER[0]], sender=OWNER)
    check("unblacklist ATTACKER succeeds", ok, err)

    ok, err = send_tx(addr, "freeze(bytes32,bytes32,address)", [CFG_ID, LEDGER_ID, ALICE[0]], sender=GUARDIAN)
    check("freeze ALICE succeeds", ok, err)
    ok, _ = send_tx(addr, "transfer(bytes32,bytes32,address,uint128)", [CFG_ID, LEDGER_ID, BOB[0], 100], sender=ALICE)
    check("transfer from frozen reverts", not ok)
    ok, _ = send_tx(addr, "burn_from(bytes32,bytes32,address,uint128)", [CFG_ID, LEDGER_ID, ALICE[0], 100], sender=MINTER)
    check("burn_from frozen account reverts", not ok)
    ok, err = send_tx(addr, "unfreeze(bytes32,bytes32,address)", [CFG_ID, LEDGER_ID, ALICE[0]], sender=OWNER)
    check("unfreeze ALICE succeeds", ok, err)

    # 11. Permit with nonce replay protection & deadline check
    now_ts = block_timestamp()
    ok, _ = send_tx(addr, "permit(bytes32,bytes32,address,address,uint128,uint64,uint64)",
                    [CFG_ID, LEDGER_ID, ALICE[0], BOB[0], 7_777, 0, now_ts - 1], sender=ALICE)
    check("permit expired deadline reverts", not ok)

    ok, _ = send_tx(addr, "permit(bytes32,bytes32,address,address,uint128,uint64,uint64)",
                    [CFG_ID, LEDGER_ID, ALICE[0], BOB[0], 7_777, 0, now_ts + 3600], sender=ATTACKER)
    check("permit by wrong caller reverts", not ok)

    ok, err = send_tx(addr, "permit(bytes32,bytes32,address,address,uint128,uint64,uint64)",
                    [CFG_ID, LEDGER_ID, ALICE[0], BOB[0], 7_777, 0, now_ts + 3600], sender=ALICE)
    check("permit valid succeeds", ok, err)
    check("nonce incremented to 1", call_u(addr, "get_nonce(bytes32,address)(uint64)", [LEDGER_ID, ALICE[0]]) == 1)
    check("permit allowance == 7_777", call_u(addr, "allowance_of(bytes32,address,address)(uint128)", [LEDGER_ID, ALICE[0], BOB[0]]) == 7_777)

    ok, _ = send_tx(addr, "permit(bytes32,bytes32,address,address,uint128,uint64,uint64)",
                    [CFG_ID, LEDGER_ID, ALICE[0], BOB[0], 9_999, 0, now_ts + 3600], sender=ALICE)
    check("permit replay nonce=0 reverts", not ok)

    ok, err = send_tx(addr, "invalidate_nonce(bytes32,bytes32)", [CFG_ID, LEDGER_ID], sender=ALICE)
    check("invalidate_nonce succeeds", ok, err)
    check("nonce incremented to 2", call_u(addr, "get_nonce(bytes32,address)(uint64)", [LEDGER_ID, ALICE[0]]) == 2)
    ok, _ = send_tx(addr, "permit(bytes32,bytes32,address,address,uint128,uint64,uint64)",
                    [CFG_ID, LEDGER_ID, ALICE[0], BOB[0], 9_999, 1, now_ts + 3600], sender=ALICE)
    check("permit with invalidated nonce=1 reverts", not ok)

    # 12. Pause & unpause
    ok, err = send_tx(addr, "pause(bytes32)", [CFG_ID], sender=GUARDIAN)
    check("pause by guardian succeeds", ok, err)
    check("is_paused == true", call_u(addr, "is_paused(bytes32)(bool)", [CFG_ID]) == 1)
    ok, _ = send_tx(addr, "transfer(bytes32,bytes32,address,uint128)", [CFG_ID, LEDGER_ID, BOB[0], 100], sender=ALICE)
    check("transfer while paused reverts", not ok)
    ok, err = send_tx(addr, "unpause(bytes32)", [CFG_ID], sender=OWNER)
    check("unpause by owner succeeds", ok, err)

    # 13. Votes delegation (exact conservation: sum(voting_power) == total_supply, zero phantom votes)
    v_alice_pre = call_u(addr, "get_votes(bytes32,address)(uint128)", [LEDGER_ID, ALICE[0]])
    v_bob_pre = call_u(addr, "get_votes(bytes32,address)(uint128)", [LEDGER_ID, BOB[0]])
    v_treas_pre = call_u(addr, "get_votes(bytes32,address)(uint128)", [LEDGER_ID, TREASURY[0]])
    check("pre-delegate ALICE votes == 270_000", v_alice_pre == 270_000, f"got {v_alice_pre}")
    check("pre-delegate BOB votes == 398_500", v_bob_pre == 398_500, f"got {v_bob_pre}")
    check("pre-delegate vote sum == total_supply (669_500)", v_alice_pre + v_bob_pre + v_treas_pre == 669_500)

    ok, err = send_tx(addr, "delegate_votes(bytes32,bytes32,address)", [CFG_ID, LEDGER_ID, BOB[0]], sender=ALICE)
    check("delegate_votes ALICE->BOB succeeds", ok, err)
    check("ALICE delegate == BOB", call_addr(addr, "get_delegate(bytes32,address)(address)", [LEDGER_ID, ALICE[0]]) == BOB[0].lower())
    check("ALICE delegated_amount == 270_000", call_u(addr, "get_delegated_amount(bytes32,address)(uint128)", [LEDGER_ID, ALICE[0]]) == 270_000)
    check("ALICE votes == 0 (no phantom votes)", call_u(addr, "get_votes(bytes32,address)(uint128)", [LEDGER_ID, ALICE[0]]) == 0)
    check("BOB votes == 668_500 (398_500 + 270_000)", call_u(addr, "get_votes(bytes32,address)(uint128)", [LEDGER_ID, BOB[0]]) == 668_500)

    # Double-delegate and spending delegated tokens must revert
    ok, _ = send_tx(addr, "delegate_votes(bytes32,bytes32,address)", [CFG_ID, LEDGER_ID, TREASURY[0]], sender=ALICE)
    check("double delegate_votes reverts", not ok)
    ok, _ = send_tx(addr, "transfer(bytes32,bytes32,address,uint128)", [CFG_ID, LEDGER_ID, BOB[0], 1_000], sender=ALICE)
    check("transfer while delegated reverts", not ok)

    # Undelegate restores voting power & transferability
    ok, err = send_tx(addr, "undelegate_votes(bytes32,bytes32)", [CFG_ID, LEDGER_ID], sender=ALICE)
    check("undelegate_votes ALICE succeeds", ok, err)
    check("post-undelegate ALICE votes == 270_000", call_u(addr, "get_votes(bytes32,address)(uint128)", [LEDGER_ID, ALICE[0]]) == 270_000)
    check("post-undelegate BOB votes == 398_500", call_u(addr, "get_votes(bytes32,address)(uint128)", [LEDGER_ID, BOB[0]]) == 398_500)

    # 14. 2-step ownership transfer
    ok, _ = send_tx(addr, "propose_owner(bytes32,address)", [CFG_ID, ZERO_ADDR], sender=OWNER)
    check("propose_owner(0x0) reverts", not ok)
    ok, err = send_tx(addr, "propose_owner(bytes32,address)", [CFG_ID, ALICE[0]], sender=OWNER)
    check("propose_owner(ALICE) succeeds", ok, err)
    ok, _ = send_tx(addr, "accept_owner(bytes32)", [CFG_ID], sender=ATTACKER)
    check("accept_owner by attacker reverts", not ok)
    ok, err = send_tx(addr, "accept_owner(bytes32)", [CFG_ID], sender=ALICE)
    check("accept_owner by ALICE succeeds", ok, err)

    # 15. Vesting schedule setup, live time-warp release, and revoke (using new owner ALICE)
    ok, err = send_tx(addr, "set_vesting_schedule(bytes32,bytes32,address,uint128,uint64)",
                    [CFG_ID, SCHED_ID, BOB[0], 1_000, 3600], sender=ALICE)
    check("set_vesting_schedule succeeds", ok, err)
    # First release succeeds immediately (treasury has 1_000 from taxed_transfer)
    ok, err = send_tx(addr, "release_vested(bytes32,bytes32,bytes32,uint128)",
                    [CFG_ID, LEDGER_ID, SCHED_ID, 400], sender=ATTACKER)
    check("release_vested 400 (keeper) succeeds", ok, err)
    check("vested released == 400", call_u(addr, "get_vested_released(bytes32)(uint128)", [SCHED_ID]) == 400)
    check("TREASURY == 600", call_u(addr, "balance_of(bytes32,address)(uint128)", [LEDGER_ID, TREASURY[0]]) == 600)
    check("BOB == 398_900", call_u(addr, "balance_of(bytes32,address)(uint128)", [LEDGER_ID, BOB[0]]) == 398_900)
    # Second release before interval must revert
    ok, _ = send_tx(addr, "release_vested(bytes32,bytes32,bytes32,uint128)",
                    [CFG_ID, LEDGER_ID, SCHED_ID, 600], sender=ATTACKER)
    check("release_vested before interval reverts", not ok)
    # Warp time past interval (3600s) and release remaining 600
    rpc_call("evm_increaseTime", [3601])
    rpc_call("evm_mine", [])
    ok, err = send_tx(addr, "release_vested(bytes32,bytes32,bytes32,uint128)",
                    [CFG_ID, LEDGER_ID, SCHED_ID, 600], sender=ATTACKER)
    check("release_vested 600 after time warp succeeds", ok, err)
    check("vested released == 1_000", call_u(addr, "get_vested_released(bytes32)(uint128)", [SCHED_ID]) == 1_000)
    check("TREASURY == 0", call_u(addr, "balance_of(bytes32,address)(uint128)", [LEDGER_ID, TREASURY[0]]) == 0)
    check("BOB == 399_500", call_u(addr, "balance_of(bytes32,address)(uint128)", [LEDGER_ID, BOB[0]]) == 399_500)
    ok, err = send_tx(addr, "revoke_vesting(bytes32,bytes32)", [CFG_ID, SCHED_ID], sender=ALICE)
    check("revoke_vesting succeeds", ok, err)

    return passed, failed


def test_submodule_runtime(mod_name, addr, name_suffix):
    passed = 0
    failed = 0

    def check(label, cond, detail=""):
        nonlocal passed, failed
        if cond:
            passed += 1
        else:
            failed += 1
            print(f"  [FAIL] {mod_name} ({name_suffix}): {label} {detail}")

    if mod_name == "erc20core":
        ok, _ = send_tx(addr, "mint(bytes32,bytes32,address,uint128)", [CFG_ID, LEDGER_ID, ALICE[0], 100], sender=ATTACKER)
        check("mint by attacker reverts", not ok)
        ok, err = send_tx(addr, "mint(bytes32,bytes32,address,uint128)", [CFG_ID, LEDGER_ID, ALICE[0], 1_000], sender=OWNER)
        check("mint 1_000 succeeds", ok, err)
        check("total_supply == 1_000", call_u(addr, "get_total_supply(bytes32)(uint128)", [CFG_ID]) == 1_000)
        check("ALICE balance == 1_000", call_u(addr, "balance_of(bytes32,address)(uint128)", [LEDGER_ID, ALICE[0]]) == 1_000)
        ok, _ = send_tx(addr, "transfer(bytes32,address,uint128)", [LEDGER_ID, BOB[0], 2_000], sender=ALICE)
        check("transfer over balance reverts", not ok)
        ok, err = send_tx(addr, "transfer(bytes32,address,uint128)", [LEDGER_ID, BOB[0], 200], sender=ALICE)
        check("transfer 200 succeeds", ok, err)
        ok, err = send_tx(addr, "approve(bytes32,address,uint128)", [LEDGER_ID, MINTER[0], 100], sender=ALICE)
        check("approve 100 succeeds", ok, err)
        ok, err = send_tx(addr, "increase_allowance(bytes32,address,uint128)", [LEDGER_ID, MINTER[0], 50], sender=ALICE)
        check("increase_allowance +50 succeeds", ok, err)
        ok, err = send_tx(addr, "decrease_allowance(bytes32,address,uint128)", [LEDGER_ID, MINTER[0], 30], sender=ALICE)
        check("decrease_allowance -30 succeeds", ok, err)
        check("allowance == 120", call_u(addr, "allowance_of(bytes32,address,address)(uint128)", [LEDGER_ID, ALICE[0], MINTER[0]]) == 120)
        ok, _ = send_tx(addr, "transfer_from(bytes32,address,address,uint128)", [LEDGER_ID, ALICE[0], BOB[0], 200], sender=MINTER)
        check("transfer_from over allowance reverts", not ok)
        ok, err = send_tx(addr, "transfer_from(bytes32,address,address,uint128)", [LEDGER_ID, ALICE[0], BOB[0], 100], sender=MINTER)
        check("transfer_from 100 succeeds", ok, err)
        check("BOB balance == 300", call_u(addr, "balance_of(bytes32,address)(uint128)", [LEDGER_ID, BOB[0]]) == 300)

    elif mod_name == "cappedtoken":
        check("max_supply == 1_000_000", call_u(addr, "get_max_supply(bytes32)(uint128)", [CFG_ID]) == 1_000_000)
        ok, _ = send_tx(addr, "mint_capped(bytes32,bytes32,address,uint128)", [CFG_ID, LEDGER_ID, ALICE[0], 1_000_001], sender=OWNER)
        check("mint_capped over cap reverts", not ok)
        ok, err = send_tx(addr, "mint_capped(bytes32,bytes32,address,uint128)", [CFG_ID, LEDGER_ID, ALICE[0], 400_000], sender=OWNER)
        check("mint_capped 400_000 succeeds", ok, err)
        check("remaining_supply == 600_000", call_u(addr, "remaining_supply(bytes32)(uint128)", [CFG_ID]) == 600_000)
        ok, err = send_tx(addr, "transfer_capped(bytes32,address,uint128)", [LEDGER_ID, BOB[0], 150_000], sender=ALICE)
        check("transfer_capped 150_000 succeeds", ok, err)
        check("BOB balance == 150_000", call_u(addr, "balance_of(bytes32,address)(uint128)", [LEDGER_ID, BOB[0]]) == 150_000)

    elif mod_name == "pausabletoken":
        check("init is_paused == false", call_u(addr, "is_paused(bytes32)(bool)", [CFG_ID]) == 0)
        ok, _ = send_tx(addr, "pause(bytes32)", [CFG_ID], sender=ATTACKER)
        check("pause by attacker reverts", not ok)
        ok, err = send_tx(addr, "pause(bytes32)", [CFG_ID], sender=GUARDIAN)
        check("pause by guardian succeeds", ok, err)
        check("is_paused == true", call_u(addr, "is_paused(bytes32)(bool)", [CFG_ID]) == 1)
        ok, _ = send_tx(addr, "transfer_when_live(bytes32,bytes32,address,uint128)", [CFG_ID, LEDGER_ID, BOB[0], 1], sender=ALICE)
        check("transfer_when_live while paused reverts", not ok)
        ok, _ = send_tx(addr, "unpause(bytes32)", [CFG_ID], sender=GUARDIAN)
        check("unpause by guardian reverts", not ok)
        ok, err = send_tx(addr, "unpause(bytes32)", [CFG_ID], sender=OWNER)
        check("unpause by owner succeeds", ok, err)
        ok, _ = send_tx(addr, "transfer_when_live(bytes32,bytes32,address,uint128)", [CFG_ID, LEDGER_ID, BOB[0], 1], sender=ALICE)
        check("transfer_when_live with 0 balance reverts", not ok)
        ok, err = send_tx(addr, "rotate_guardian(bytes32,address)", [CFG_ID, MINTER[0]], sender=OWNER)
        check("rotate_guardian succeeds", ok, err)
        ok, _ = send_tx(addr, "pause(bytes32)", [CFG_ID], sender=GUARDIAN)
        check("pause by old guardian reverts", not ok)
        ok, err = send_tx(addr, "pause(bytes32)", [CFG_ID], sender=MINTER)
        check("pause by new guardian succeeds", ok, err)
        ok, err = send_tx(addr, "propose_owner(bytes32,address)", [CFG_ID, ALICE[0]], sender=OWNER)
        check("propose_owner succeeds", ok, err)
        ok, _ = send_tx(addr, "accept_owner(bytes32)", [CFG_ID], sender=ATTACKER)
        check("accept_owner by attacker reverts", not ok)
        ok, err = send_tx(addr, "accept_owner(bytes32)", [CFG_ID], sender=ALICE)
        check("accept_owner by ALICE succeeds", ok, err)
        ok, err = send_tx(addr, "unpause(bytes32)", [CFG_ID], sender=ALICE)
        check("unpause by new owner ALICE succeeds", ok, err)

    elif mod_name == "burnabletoken":
        ok, err = send_tx(addr, "mint(bytes32,bytes32,address,uint128)", [CFG_ID, LEDGER_ID, ALICE[0], 1_000], sender=OWNER)
        check("mint 1_000 succeeds", ok, err)
        ok, _ = send_tx(addr, "burn(bytes32,bytes32,uint128)", [CFG_ID, LEDGER_ID, 2_000], sender=ALICE)
        check("burn over balance reverts", not ok)
        ok, err = send_tx(addr, "burn(bytes32,bytes32,uint128)", [CFG_ID, LEDGER_ID, 300], sender=ALICE)
        check("burn 300 succeeds", ok, err)
        ok, err = send_tx(addr, "approve(bytes32,address,uint128)", [LEDGER_ID, MINTER[0], 200], sender=ALICE)
        check("approve 200 succeeds", ok, err)
        ok, err = send_tx(addr, "burn_from(bytes32,bytes32,address,uint128)", [CFG_ID, LEDGER_ID, ALICE[0], 150], sender=MINTER)
        check("burn_from 150 succeeds", ok, err)
        check("total_burned == 450", call_u(addr, "get_total_burned(bytes32)(uint128)", [CFG_ID]) == 450)
        check("ALICE balance == 550", call_u(addr, "balance_of(bytes32,address)(uint128)", [LEDGER_ID, ALICE[0]]) == 550)

    elif mod_name == "accesstoken":
        ok, _ = send_tx(addr, "role_mint(bytes32,bytes32,address,uint128)", [CFG_ID, LEDGER_ID, ALICE[0], 100], sender=MINTER)
        check("role_mint before add_minter reverts", not ok)
        ok, err = send_tx(addr, "add_minter(bytes32,bytes32,address)", [CFG_ID, LEDGER_ID, MINTER[0]], sender=OWNER)
        check("add_minter succeeds", ok, err)
        check("is_minter == true", call_u(addr, "is_minter(bytes32,address)(bool)", [LEDGER_ID, MINTER[0]]) == 1)
        ok, err = send_tx(addr, "role_mint(bytes32,bytes32,address,uint128)", [CFG_ID, LEDGER_ID, ALICE[0], 1_000], sender=MINTER)
        check("role_mint 1_000 succeeds", ok, err)
        ok, err = send_tx(addr, "remove_minter(bytes32,bytes32,address)", [CFG_ID, LEDGER_ID, MINTER[0]], sender=OWNER)
        check("remove_minter succeeds", ok, err)
        check("is_minter == false", call_u(addr, "is_minter(bytes32,address)(bool)", [LEDGER_ID, MINTER[0]]) == 0)
        ok, err = send_tx(addr, "blacklist(bytes32,bytes32,address)", [CFG_ID, LEDGER_ID, ATTACKER[0]], sender=OWNER)
        check("blacklist succeeds", ok, err)
        check("is_blacklisted == true", call_u(addr, "is_blacklisted(bytes32,address)(bool)", [LEDGER_ID, ATTACKER[0]]) == 1)
        ok, _ = send_tx(addr, "safe_transfer(bytes32,address,uint128)", [LEDGER_ID, ATTACKER[0], 50], sender=ALICE)
        check("safe_transfer to blacklisted reverts", not ok)
        ok, err = send_tx(addr, "unblacklist(bytes32,bytes32,address)", [CFG_ID, LEDGER_ID, ATTACKER[0]], sender=OWNER)
        check("unblacklist succeeds", ok, err)
        ok, err = send_tx(addr, "freeze(bytes32,bytes32,address)", [CFG_ID, LEDGER_ID, ALICE[0]], sender=OWNER)
        check("freeze succeeds", ok, err)
        check("is_frozen == true", call_u(addr, "is_frozen(bytes32,address)(bool)", [LEDGER_ID, ALICE[0]]) == 1)
        ok, _ = send_tx(addr, "safe_transfer(bytes32,address,uint128)", [LEDGER_ID, BOB[0], 50], sender=ALICE)
        check("safe_transfer from frozen reverts", not ok)
        ok, err = send_tx(addr, "unfreeze(bytes32,bytes32,address)", [CFG_ID, LEDGER_ID, ALICE[0]], sender=OWNER)
        check("unfreeze succeeds", ok, err)
        ok, err = send_tx(addr, "safe_transfer(bytes32,address,uint128)", [LEDGER_ID, BOB[0], 50], sender=ALICE)
        check("safe_transfer succeeds", ok, err)

    elif mod_name == "taxabletoken":
        ok, err = send_tx(addr, "mint(bytes32,bytes32,address,uint128)", [CFG_ID, LEDGER_ID, ALICE[0], 100_000], sender=OWNER)
        check("mint 100_000 succeeds", ok, err)
        ok, _ = send_tx(addr, "set_fees(bytes32,uint128,uint128)", [CFG_ID, 1001, 50], sender=OWNER)
        check("set_fees transfer_bps > 1000 reverts", not ok)
        ok, err = send_tx(addr, "set_fees(bytes32,uint128,uint128)", [CFG_ID, 200, 100], sender=OWNER)
        check("set_fees(200, 100) succeeds", ok, err)
        ok, _ = send_tx(addr, "set_treasury(bytes32,address)", [CFG_ID, ZERO_ADDR], sender=OWNER)
        check("set_treasury(0) reverts", not ok)
        ok, err = send_tx(addr, "set_treasury(bytes32,address)", [CFG_ID, TREASURY[0]], sender=OWNER)
        check("set_treasury succeeds", ok, err)
        ok, err = send_tx(addr, "taxed_transfer(bytes32,bytes32,address,uint128)", [CFG_ID, LEDGER_ID, BOB[0], 10_000], sender=ALICE)
        check("taxed_transfer 10_000 succeeds", ok, err)
        check("BOB == 9_700", call_u(addr, "balance_of(bytes32,address)(uint128)", [LEDGER_ID, BOB[0]]) == 9_700)
        check("TREASURY == 200", call_u(addr, "balance_of(bytes32,address)(uint128)", [LEDGER_ID, TREASURY[0]]) == 200)
        check("fees_collected == 200", call_u(addr, "get_fees_collected(bytes32)(uint128)", [CFG_ID]) == 200)
        ok, _ = send_tx(addr, "exempt_transfer(bytes32,bytes32,address,uint128)", [CFG_ID, LEDGER_ID, BOB[0], 500], sender=ALICE)
        check("exempt_transfer before set_exempt reverts", not ok)
        ok, err = send_tx(addr, "set_exempt(bytes32,bytes32,address,bool)", [CFG_ID, LEDGER_ID, ALICE[0], "true"], sender=OWNER)
        check("set_exempt succeeds", ok, err)
        ok, err = send_tx(addr, "exempt_transfer(bytes32,bytes32,address,uint128)", [CFG_ID, LEDGER_ID, BOB[0], 500], sender=ALICE)
        check("exempt_transfer 500 succeeds", ok, err)
        check("BOB == 10_200", call_u(addr, "balance_of(bytes32,address)(uint128)", [LEDGER_ID, BOB[0]]) == 10_200)

    elif mod_name == "snapshottoken":
        ok, err = send_tx(addr, "mint(bytes32,bytes32,address,uint128)", [CFG_ID, LEDGER_ID, ALICE[0], 5_000], sender=OWNER)
        check("mint 5_000 succeeds", ok, err)
        ok, err = send_tx(addr, "take_snapshot(bytes32,bytes32)", [CFG_ID, LEDGER_ID], sender=OWNER)
        check("take_snapshot succeeds", ok, err)
        check("current_snapshot_id == 1", call_u(addr, "current_snapshot_id(bytes32)(uint64)", [CFG_ID]) == 1)
        ok, err = send_tx(addr, "record_balance_snapshot(bytes32,bytes32,address)", [CFG_ID, LEDGER_ID, ALICE[0]], sender=OWNER)
        check("record_balance_snapshot succeeds", ok, err)
        check("get_supply_at(1) == 5_000", call_u(addr, "get_supply_at(bytes32,uint64)(uint128)", [LEDGER_ID, 1]) == 5_000)
        check("get_balance_at(1, ALICE) == 5_000", call_u(addr, "get_balance_at(bytes32,uint64,address)(uint128)", [LEDGER_ID, 1, ALICE[0]]) == 5_000)

    elif mod_name == "votestoken":
        ok, err = send_tx(addr, "mint(bytes32,bytes32,address,uint128)", [CFG_ID, LEDGER_ID, ALICE[0], 1_000], sender=OWNER)
        check("mint 1_000 succeeds", ok, err)
        check("ALICE votes == 1_000", call_u(addr, "get_votes(bytes32,address)(uint128)", [LEDGER_ID, ALICE[0]]) == 1_000)
        ok, err = send_tx(addr, "delegate_votes(bytes32,bytes32,address)", [CFG_ID, LEDGER_ID, BOB[0]], sender=ALICE)
        check("delegate_votes succeeds", ok, err)
        check("ALICE delegate == BOB", call_addr(addr, "get_delegate(bytes32,address)(address)", [LEDGER_ID, ALICE[0]]) == BOB[0].lower())
        check("ALICE votes == 0", call_u(addr, "get_votes(bytes32,address)(uint128)", [LEDGER_ID, ALICE[0]]) == 0)
        check("BOB votes == 1_000", call_u(addr, "get_votes(bytes32,address)(uint128)", [LEDGER_ID, BOB[0]]) == 1_000)
        ok, _ = send_tx(addr, "transfer_votes(bytes32,address,uint128)", [LEDGER_ID, BOB[0], 100], sender=ALICE)
        check("transfer_votes while delegated reverts", not ok)
        ok, err = send_tx(addr, "undelegate_votes(bytes32,bytes32)", [CFG_ID, LEDGER_ID], sender=ALICE)
        check("undelegate_votes succeeds", ok, err)
        check("ALICE votes restored == 1_000", call_u(addr, "get_votes(bytes32,address)(uint128)", [LEDGER_ID, ALICE[0]]) == 1_000)
        ok, err = send_tx(addr, "transfer_votes(bytes32,address,uint128)", [LEDGER_ID, BOB[0], 250], sender=ALICE)
        check("transfer_votes 250 succeeds", ok, err)
        check("BOB votes == 250", call_u(addr, "get_votes(bytes32,address)(uint128)", [LEDGER_ID, BOB[0]]) == 250)

    elif mod_name == "permittoken":
        now_ts = block_timestamp()
        ok, _ = send_tx(addr, "permit(bytes32,address,address,uint128,uint64,uint64)",
                        [LEDGER_ID, ALICE[0], BOB[0], 500, 0, now_ts - 1], sender=ALICE)
        check("permit expired reverts", not ok)
        ok, _ = send_tx(addr, "permit(bytes32,address,address,uint128,uint64,uint64)",
                        [LEDGER_ID, ALICE[0], BOB[0], 500, 0, now_ts + 3600], sender=ATTACKER)
        check("permit wrong caller reverts", not ok)
        ok, err = send_tx(addr, "permit(bytes32,address,address,uint128,uint64,uint64)",
                        [LEDGER_ID, ALICE[0], BOB[0], 500, 0, now_ts + 3600], sender=ALICE)
        check("permit valid succeeds", ok, err)
        check("get_nonce == 1", call_u(addr, "get_nonce(bytes32,address)(uint64)", [LEDGER_ID, ALICE[0]]) == 1)
        check("allowance_of == 500", call_u(addr, "allowance_of(bytes32,address,address)(uint128)", [LEDGER_ID, ALICE[0], BOB[0]]) == 500)
        ok, _ = send_tx(addr, "permit(bytes32,address,address,uint128,uint64,uint64)",
                        [LEDGER_ID, ALICE[0], BOB[0], 999, 0, now_ts + 3600], sender=ALICE)
        check("permit replay reverts", not ok)
        ok, err = send_tx(addr, "invalidate_nonce(bytes32)", [LEDGER_ID], sender=ALICE)
        check("invalidate_nonce succeeds", ok, err)
        check("get_nonce == 2", call_u(addr, "get_nonce(bytes32,address)(uint64)", [LEDGER_ID, ALICE[0]]) == 2)

    elif mod_name == "vestingtoken":
        ok, _ = send_tx(addr, "set_schedule(bytes32,address,uint128,uint64)", [SCHED_ID, BOB[0], 10_000, 3600], sender=ATTACKER)
        check("set_schedule by attacker reverts", not ok)
        ok, err = send_tx(addr, "set_schedule(bytes32,address,uint128,uint64)", [SCHED_ID, BOB[0], 10_000, 3600], sender=OWNER)
        check("set_schedule succeeds", ok, err)
        ok, err = send_tx(addr, "fund_pool(bytes32,uint128)", [SCHED_ID, 10_000], sender=OWNER)
        check("fund_pool 10_000 succeeds", ok, err)
        ok, err = send_tx(addr, "release_vested(bytes32,bytes32,uint128)", [SCHED_ID, LEDGER_ID, 4_000], sender=ATTACKER)
        check("release_vested 4_000 succeeds", ok, err)
        check("get_released == 4_000", call_u(addr, "get_released(bytes32)(uint128)", [SCHED_ID]) == 4_000)
        check("BOB balance == 4_000", call_u(addr, "balance_of(bytes32,address)(uint128)", [LEDGER_ID, BOB[0]]) == 4_000)
        ok, _ = send_tx(addr, "release_vested(bytes32,bytes32,uint128)", [SCHED_ID, LEDGER_ID, 6_000], sender=ATTACKER)
        check("release_vested before interval reverts", not ok)
        rpc_call("evm_increaseTime", [3601])
        rpc_call("evm_mine", [])
        ok, err = send_tx(addr, "release_vested(bytes32,bytes32,uint128)", [SCHED_ID, LEDGER_ID, 6_000], sender=ATTACKER)
        check("release_vested 6_000 after warp succeeds", ok, err)
        check("get_released == 10_000", call_u(addr, "get_released(bytes32)(uint128)", [SCHED_ID]) == 10_000)
        check("BOB balance == 10_000", call_u(addr, "balance_of(bytes32,address)(uint128)", [LEDGER_ID, BOB[0]]) == 10_000)
        ok, err = send_tx(addr, "revoke_schedule(bytes32)", [SCHED_ID], sender=OWNER)
        check("revoke_schedule succeeds", ok, err)
        ok, _ = send_tx(addr, "release_vested(bytes32,bytes32,uint128)", [SCHED_ID, LEDGER_ID, 1], sender=ATTACKER)
        check("release_vested after revoke reverts", not ok)
        ok, _ = send_tx(addr, "set_schedule(bytes32,address,uint128,uint64)", [SCHED_ID, BOB[0], 5_000, 3600], sender=OWNER)
        check("set_schedule total_amount < released reverts", not ok)

    return passed, failed


def main():
    anvil_proc = subprocess.Popen(
        [ANVIL, "--port", str(PORT), "--silent", "--hardfork", "cancun"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    time.sleep(1.5)
    total_pass = 0
    total_fail = 0
    try:
        variants = [
            ("native-shanghai", (ROOT / "out/token_suite/fulltoken.bin").read_text().strip()),
            ("native-cancun",   (ROOT / "out/token_suite_cancun/fulltoken.bin").read_text().strip()),
            ("yul-shanghai",    compile_yul(ROOT / "out/token_suite/fulltoken.yul")),
            ("yul-cancun",      compile_yul(ROOT / "out/token_suite_cancun/fulltoken.yul")),
        ]
        for name, bytecode in variants:
            p, f = test_variant(name, bytecode)
            print(f"[FullToken {name}] {p}/{p + f} PASS, {f} FAIL")
            total_pass += p
            total_fail += f

        # Deploy all 10 standalone sub-modules (native .bin + solc .yul)
        submodules = [
            ("erc20core",    abi_encode("f(bytes32,address)", CFG_ID, OWNER[0])),
            ("cappedtoken",  abi_encode("f(bytes32,address,uint128)", CFG_ID, OWNER[0], 1_000_000)),
            ("pausabletoken",abi_encode("f(bytes32,address,address)", CFG_ID, OWNER[0], GUARDIAN[0])),
            ("burnabletoken",abi_encode("f(bytes32,address)", CFG_ID, OWNER[0])),
            ("accesstoken",  abi_encode("f(bytes32,address)", CFG_ID, OWNER[0])),
            ("taxabletoken", abi_encode("f(bytes32,address,address)", CFG_ID, OWNER[0], TREASURY[0])),
            ("snapshottoken",abi_encode("f(bytes32,address)", CFG_ID, OWNER[0])),
            ("votestoken",   abi_encode("f(bytes32,address)", CFG_ID, OWNER[0])),
            ("permittoken",  abi_encode("f(bytes32,address,uint64)", CFG_ID, OWNER[0], 1)),
            ("vestingtoken", abi_encode("f(bytes32,address,address,uint128,uint64)", SCHED_ID, OWNER[0], BOB[0], 10_000, 86400)),
        ]
        sub_ok = 0
        sub_pass = 0
        sub_fail = 0
        for mod_name, ctor_hex in submodules:
            nat_hex = (ROOT / f"out/token_suite/{mod_name}.bin").read_text().strip()
            a1, e1 = deploy_hex(nat_hex, ctor_hex)
            yul_hex = compile_yul(ROOT / f"out/token_suite/{mod_name}.yul")
            a2, e2 = deploy_hex(yul_hex, ctor_hex)
            if a1 and a2:
                sub_ok += 1
                p1, f1 = test_submodule_runtime(mod_name, a1, "native")
                p2, f2 = test_submodule_runtime(mod_name, a2, "yul")
                sub_pass += p1 + p2
                sub_fail += f1 + f2
                print(f"  [Sub-module {mod_name:14s}] native={p1}/{p1+f1} yul={p2}/{p2+f2}")
            else:
                total_fail += 1
                print(f"  [FAIL] submodule {mod_name}: native={e1} yul={e2}")
        print(f"[Sub-modules] {sub_ok}/{len(submodules)} deployed, {sub_pass}/{sub_pass + sub_fail} runtime checks PASS, {sub_fail} FAIL")
        total_pass += sub_ok + sub_pass
        total_fail += sub_fail

        print(f"\nTOTAL: {total_pass} PASS, {total_fail} FAIL")
        sys.exit(0 if total_fail == 0 else 1)
    finally:
        anvil_proc.terminate()
        anvil_proc.wait(timeout=5)


if __name__ == "__main__":
    main()
