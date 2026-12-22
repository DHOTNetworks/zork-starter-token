#!/usr/bin/env python3
"""
Live Solana (Agave 4.4.2) verification suite for FullToken.
Deploys and executes BOTH:
  1) Standalone LLVM IR (.ll -> SBPF v3 .so)
  2) Zero-dependency no_std Rust SBF crate (.rs -> cargo-build-sbf .so)
on a live `solana-test-validator`.
"""

import base64
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import urllib.request

from nacl.signing import SigningKey

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
HOME = os.path.expanduser("~")
SOLANA_BIN = os.path.join(HOME, ".local", "share", "solana", "install", "active_release", "bin")
SOLANA_CLI = os.path.join(SOLANA_BIN, "solana")
SOLANA_KEYGEN = os.path.join(SOLANA_BIN, "solana-keygen")
SOLANA_VALIDATOR = os.path.join(SOLANA_BIN, "solana-test-validator")
CARGO_BUILD_SBF = os.path.join(SOLANA_BIN, "cargo-build-sbf")

RPC_PORT = 18897
FAUCET_PORT = 19901
RPC_URL = f"http://127.0.0.1:{RPC_PORT}"

B58_ALPHABET = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
B58_MAP = {c: i for i, c in enumerate(B58_ALPHABET)}


def b58encode(b: bytes) -> str:
    n = int.from_bytes(b, "big")
    out = bytearray()
    while n > 0:
        n, r = divmod(n, 58)
        out.append(B58_ALPHABET[r])
    for byte in b:
        if byte == 0:
            out.append(B58_ALPHABET[0])
        else:
            break
    return bytes(reversed(out)).decode()


def b58decode(s: str) -> bytes:
    n = 0
    for ch in s.encode():
        n = n * 58 + B58_MAP[ch]
    b = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    pad = 0
    for ch in s:
        if ch == "1":
            pad += 1
        else:
            break
    return b"\x00" * pad + b


def compact_u16(n: int) -> bytes:
    out = bytearray()
    while True:
        elem = n & 0x7F
        n >>= 7
        if n == 0:
            out.append(elem)
            return bytes(out)
        out.append(elem | 0x80)


def u128_le(v: int) -> bytes:
    return v.to_bytes(16, "little", signed=False)


def hash_pubkey_128(pk: bytes) -> int:
    MASK64 = (1 << 64) - 1
    lo = (-3750763034362895579) & MASK64
    hi = (-8925532866252464924) & MASK64
    for b in pk:
        lo = ((lo ^ b) * 1099511628211) & MASK64
        b_add = (b + (-7046029254386353131)) & MASK64
        hi_xor = hi ^ b_add
        hi_rot = ((hi_xor << 13) | (hi_xor >> 51)) & MASK64
        hi = (hi_rot * ((-4658895280553007687) & MASK64)) & MASK64
    lo_rr = ((lo >> 17) | (lo << 47)) & MASK64
    hi = ((hi ^ lo_rr) * ((-7723592293110705685) & MASK64)) & MASK64
    return ((hi << 64) | lo) | 1


def pubkey_bytes(sk: SigningKey) -> bytes:
    return bytes(sk.verify_key)


def load_keypair(path: str) -> SigningKey:
    with open(path) as f:
        arr = json.load(f)
    return SigningKey(bytes(arr[:32]))


def rpc(method: str, params=None):
    payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or []}).encode()
    req = urllib.request.Request(RPC_URL, data=payload, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        data = json.loads(resp.read().decode())
    if "error" in data:
        raise RuntimeError(f"RPC {method} error: {data['error']}")
    return data["result"]


def wait_ready():
    for _ in range(90):
        try:
            if rpc("getHealth") == "ok":
                return
        except Exception:
            pass
        time.sleep(0.5)
    raise RuntimeError("solana-test-validator did not become ready")


def wait_confirmed(sig: str):
    for _ in range(80):
        res = rpc("getSignatureStatuses", [[sig], {"searchTransactionHistory": True}])
        st = res["value"][0]
        if st is not None:
            return st
        time.sleep(0.25)
    raise RuntimeError(f"timeout waiting for signature {sig}")


def build_and_send_tx(signers, instructions, fee_payer):
    bh_str = rpc("getLatestBlockhash", [{"commitment": "confirmed"}])["value"]["blockhash"]
    bh = b58decode(bh_str)

    meta = {}
    for pk_sk in signers:
        pk = pubkey_bytes(pk_sk)
        meta[pk] = [True, pk == pubkey_bytes(fee_payer)]
    for prog_pk, accounts, _ in instructions:
        meta.setdefault(prog_pk, [False, False])
        for pk, is_sig, is_wr in accounts:
            prev = meta.get(pk, [False, False])
            meta[pk] = [prev[0] or is_sig, prev[1] or is_wr]

    fee_pk = pubkey_bytes(fee_payer)
    ordered = [fee_pk]
    for pk, (is_sig, is_wr) in meta.items():
        if pk != fee_pk and is_sig and is_wr:
            ordered.append(pk)
    for pk, (is_sig, is_wr) in meta.items():
        if pk != fee_pk and is_sig and not is_wr:
            ordered.append(pk)
    for pk, (is_sig, is_wr) in meta.items():
        if pk != fee_pk and not is_sig and is_wr:
            ordered.append(pk)
    for pk, (is_sig, is_wr) in meta.items():
        if pk != fee_pk and not is_sig and not is_wr:
            ordered.append(pk)

    idx = {pk: i for i, pk in enumerate(ordered)}
    num_req_sig = sum(1 for pk in ordered if meta[pk][0])
    num_ro_sig = sum(1 for pk in ordered if meta[pk][0] and not meta[pk][1])
    num_ro_unsigned = sum(1 for pk in ordered if not meta[pk][0] and not meta[pk][1])

    msg = bytearray()
    msg += bytes([num_req_sig, num_ro_sig, num_ro_unsigned])
    msg += compact_u16(len(ordered))
    for pk in ordered:
        msg += pk
    msg += bh
    msg += compact_u16(len(instructions))
    for prog_pk, accounts, data in instructions:
        msg.append(idx[prog_pk])
        msg += compact_u16(len(accounts))
        for pk, _, _ in accounts:
            msg.append(idx[pk])
        msg += compact_u16(len(data))
        msg += data

    sk_map = {pubkey_bytes(sk): sk for sk in signers}
    sigs = [sk_map[pk].sign(bytes(msg)).signature for pk in ordered[:num_req_sig]]
    tx = compact_u16(len(sigs)) + b"".join(sigs) + bytes(msg)
    tx_b64 = base64.b64encode(tx).decode()

    payload = json.dumps({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "sendTransaction",
        "params": [tx_b64, {"encoding": "base64", "skipPreflight": True, "preflightCommitment": "confirmed"}],
    }).encode()
    req = urllib.request.Request(RPC_URL, data=payload, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        res = json.loads(resp.read().decode())
    if "error" in res:
        return False, "rpc_err", None, [str(res["error"])]
    sig = res["result"]
    wait_confirmed(sig)
    tx_info = None
    for _ in range(20):
        tx_info = rpc("getTransaction", [sig, {"encoding": "json", "commitment": "confirmed", "maxSupportedTransactionVersion": 0}])
        if tx_info is not None:
            break
        time.sleep(0.2)
    if tx_info is None:
        return False, "tx_not_found", None, []
    tx_meta = tx_info["meta"]
    err = tx_meta["err"]
    logs = tx_meta.get("logMessages", [])
    ret = None
    if tx_meta.get("returnData"):
        ret = base64.b64decode(tx_meta["returnData"]["data"][0])
    if err is None:
        return True, 0, ret, logs
    return False, extract_custom_err(err), ret, logs


def extract_custom_err(err):
    if isinstance(err, dict) and "InstructionError" in err:
        ie = err["InstructionError"][1]
        if isinstance(ie, dict) and "Custom" in ie:
            return ie["Custom"]
        return str(ie)
    return str(err)


def create_program_account(payer_sk, new_sk, owner_pk, size):
    lamports = rpc("getMinimumBalanceForRentExemption", [size])
    sys_prog = b"\x00" * 32
    data = struct.pack("<IQ", 0, lamports) + struct.pack("<Q", size) + owner_pk
    ok, code, _, logs = build_and_send_tx(
        [payer_sk, new_sk],
        [(sys_prog, [(pubkey_bytes(payer_sk), True, True), (pubkey_bytes(new_sk), True, True)], data)],
        fee_payer=payer_sk,
    )
    assert ok, f"CreateAccount failed: {code} {logs}"


def compile_rs_to_sbf_so(rs_path, out_dir, stem):
    crate_dir = os.path.join(out_dir, f"{stem}_crate")
    src_dir = os.path.join(crate_dir, "src")
    os.makedirs(src_dir, exist_ok=True)
    shutil.copy2(rs_path, os.path.join(src_dir, "lib.rs"))
    with open(os.path.join(crate_dir, "Cargo.toml"), "w") as f:
        f.write(
            f'[package]\nname = "{stem}_sbf"\nversion = "0.1.0"\nedition = "2021"\n\n'
            f'[lib]\ncrate-type = ["cdylib"]\n\n'
            f'[profile.release]\nopt-level = 2\npanic = "abort"\n'
        )
    subprocess.check_call(
        [CARGO_BUILD_SBF, "--manifest-path", os.path.join(crate_dir, "Cargo.toml"), "--offline"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    so_path = os.path.join(crate_dir, "target", "deploy", f"{stem}_sbf.so")
    assert os.path.exists(so_path), f"missing {so_path}"
    return so_path


def deploy_so(so_path, prog_kp_path, payer_kp_path):
    cmd = [
        SOLANA_CLI, "program", "deploy", so_path,
        "--program-id", prog_kp_path,
        "--keypair", payer_kp_path,
        "--url", RPC_URL,
        "--commitment", "confirmed",
    ]
    r = subprocess.run(cmd, capture_output=True, text=True)
    assert r.returncode == 0, f"deploy failed for {so_path}:\n{r.stdout}\n{r.stderr}"


def test_fulltoken_live(label, prog_pk, payer_sk, owner_sk, guardian_sk, treasury_sk, alice_sk, bob_sk, attacker_sk, idl):
    disc = {ix["name"]: ix["discriminant"] for ix in idl["instructions"]}
    passed = 0
    failed = 0

    def check(name, cond, detail=""):
        nonlocal passed, failed
        if cond:
            passed += 1
        else:
            failed += 1
            print(f"  [FAIL] {label}: {name} {detail}")

    state_sk = SigningKey.generate()
    state_pk = pubkey_bytes(state_sk)
    create_program_account(payer_sk, state_sk, prog_pk, 65536)

    bad_state_sk = SigningKey.generate()
    bad_state_pk = pubkey_bytes(bad_state_sk)
    create_program_account(payer_sk, bad_state_sk, b"\x00" * 32, 64)

    owner_id = hash_pubkey_128(pubkey_bytes(owner_sk))
    guardian_id = hash_pubkey_128(pubkey_bytes(guardian_sk))
    treasury_id = hash_pubkey_128(pubkey_bytes(treasury_sk))
    alice_id = hash_pubkey_128(pubkey_bytes(alice_sk))
    bob_id = hash_pubkey_128(pubkey_bytes(bob_sk))
    attacker_id = hash_pubkey_128(pubkey_bytes(attacker_sk))
    cfg_id = 0
    ledger_id = 0
    sched_id = 1

    def call_ix(ix_name, args_bytes, signer_sks, use_state_pk=None, extra_accounts=None):
        st = use_state_pk or state_pk
        accts = [(st, False, True)] + [(pubkey_bytes(s), True, False) for s in signer_sks] + (extra_accounts or [])
        ix_data = bytes([disc[ix_name]]) + args_bytes
        return build_and_send_tx([payer_sk] + signer_sks, [(prog_pk, accts, ix_data)], fee_payer=payer_sk)

    def ret_u128(ret):
        if ret is None or len(ret) < 16:
            return None
        return int.from_bytes(ret[:16], "little")

    # 1. Owner != program_id -> Custom(8)
    ok, code, _, _ = call_ix("get_supply", u128_le(cfg_id), [owner_sk], use_state_pk=bad_state_pk)
    check("wrong state owner rejected (Custom(8))", not ok and code == 8, f"got ok={ok} code={code}")

    # 2. Action before init -> Custom(18)
    ok, code, _, _ = call_ix("pause", u128_le(cfg_id), [guardian_sk])
    check("pause before init rejected (Custom(18))", not ok and code == 18, f"got ok={ok} code={code}")

    # 3. Init with zero address -> Custom(17)
    init_zero = u128_le(cfg_id) + u128_le(0) + u128_le(guardian_id) + u128_le(treasury_id) + u128_le(1_000_000)
    ok, code, _, _ = call_ix("init", init_zero, [owner_sk])
    check("init zero owner rejected (Custom(17))", not ok and code == 17, f"got ok={ok} code={code}")

    # 4. Valid init
    init_ok = u128_le(cfg_id) + u128_le(owner_id) + u128_le(guardian_id) + u128_le(treasury_id) + u128_le(1_000_000)
    ok, code, _, logs = call_ix("init", init_ok, [owner_sk])
    check("valid init succeeds", ok, f"code={code} logs={logs}")

    # 5. Double init -> Custom(5) (distinct signer key to avoid duplicate tx sig in same block)
    ok, code, _, _ = call_ix("init", init_ok, [attacker_sk])
    check("double init rejected (Custom(5))", not ok and code == 5, f"got ok={ok} code={code}")

    # 6. Initial views
    ok, code, ret, _ = call_ix("get_supply", u128_le(cfg_id), [owner_sk])
    check("get_supply == 0", ok and ret_u128(ret) == 0, f"ok={ok} code={code} ret={ret_u128(ret)}")
    ok, code, ret, _ = call_ix("get_max_supply", u128_le(cfg_id), [owner_sk])
    check("get_max_supply == 1_000_000", ok and ret_u128(ret) == 1_000_000, f"ok={ok} code={code} ret={ret_u128(ret)}")

    # 7. Mint unauthorized -> Custom(13)
    ok, code, _, _ = call_ix("mint", u128_le(cfg_id) + u128_le(ledger_id) + u128_le(alice_id) + u128_le(100), [attacker_sk])
    check("mint by attacker rejected (Custom(13))", not ok and code == 13, f"got ok={ok} code={code}")

    # 8. Mint valid
    ok, code, _, _ = call_ix("mint", u128_le(cfg_id) + u128_le(ledger_id) + u128_le(alice_id) + u128_le(500_000), [owner_sk])
    check("mint 500_000 to ALICE succeeds", ok, f"code={code}")

    ok, code, ret, _ = call_ix("balance_of", u128_le(ledger_id) + u128_le(alice_id), [owner_sk])
    check("balance_of(ALICE) == 500_000", ok and ret_u128(ret) == 500_000, f"ok={ok} ret={ret_u128(ret)}")

    # 9. Transfer ALICE -> BOB
    ok, code, _, _ = call_ix("transfer", u128_le(cfg_id) + u128_le(ledger_id) + u128_le(bob_id) + u128_le(100_000), [alice_sk])
    check("transfer 100_000 ALICE->BOB succeeds", ok, f"code={code}")
    ok, code, ret, _ = call_ix("balance_of", u128_le(ledger_id) + u128_le(bob_id), [owner_sk])
    check("balance_of(BOB) == 100_000", ok and ret_u128(ret) == 100_000, f"ok={ok} ret={ret_u128(ret)}")

    # 10. Pause & unpause
    ok, code, _, _ = call_ix("pause", u128_le(cfg_id), [guardian_sk])
    check("pause by guardian succeeds", ok, f"code={code}")
    ok, code, _, _ = call_ix("transfer", u128_le(cfg_id) + u128_le(ledger_id) + u128_le(bob_id) + u128_le(10), [alice_sk])
    check("transfer while paused rejected", not ok, f"got ok={ok} code={code}")
    ok, code, _, _ = call_ix("unpause", u128_le(cfg_id), [owner_sk])
    check("unpause by owner succeeds", ok, f"code={code}")

    # 11. Burn by BOB
    ok, code, _, _ = call_ix("burn", u128_le(cfg_id) + u128_le(ledger_id) + u128_le(20_000), [bob_sk])
    check("burn 20_000 by BOB succeeds", ok, f"code={code}")
    ok, code, ret, _ = call_ix("get_burned", u128_le(cfg_id), [owner_sk])
    check("get_burned == 20_000", ok and ret_u128(ret) == 20_000, f"ok={ok} ret={ret_u128(ret)}")

    # 12. Snapshot
    ok, code, _, _ = call_ix("take_snapshot", u128_le(cfg_id) + u128_le(ledger_id), [owner_sk])
    check("take_snapshot succeeds", ok, f"code={code}")
    ok, code, ret, _ = call_ix("get_snapshot_id", u128_le(cfg_id), [owner_sk])
    check("get_snapshot_id == 1", ok and ret_u128(ret) == 1, f"ok={ok} ret={ret_u128(ret)}")
    ok, code, _, _ = call_ix("record_balance_snapshot", u128_le(cfg_id) + u128_le(ledger_id) + u128_le(alice_id), [owner_sk])
    check("record_balance_snapshot(ALICE) succeeds", ok, f"code={code}")
    ok, code, ret, _ = call_ix("get_supply_at", u128_le(ledger_id) + u128_le(1), [owner_sk])
    check("get_supply_at(1) == 480_000", ok and ret_u128(ret) == 480_000, f"ok={ok} ret={ret_u128(ret)}")
    ok, code, ret, _ = call_ix("get_balance_at", u128_le(ledger_id) + u128_le(1) + u128_le(alice_id), [owner_sk])
    check("get_balance_at(1, ALICE) == 400_000", ok and ret_u128(ret) == 400_000, f"ok={ok} ret={ret_u128(ret)}")

    # 13. Taxable transfer (100 bps fee = 1%, 50 bps burn = 0.5%)
    ok, code, _, _ = call_ix("set_fees", u128_le(cfg_id) + u128_le(1001) + u128_le(50), [owner_sk])
    check("set_fees transfer_bps > 1000 rejected", not ok, f"got ok={ok} code={code}")
    ok, code, _, _ = call_ix("set_fees", u128_le(cfg_id) + u128_le(100) + u128_le(501), [owner_sk])
    check("set_fees burn_bps > 500 rejected", not ok, f"got ok={ok} code={code}")
    ok, code, _, _ = call_ix("set_fees", u128_le(cfg_id) + u128_le(200) + u128_le(100), [owner_sk])
    check("set_fees(200, 100) succeeds", ok, f"code={code}")
    ok, code, _, _ = call_ix("set_fees", u128_le(cfg_id) + u128_le(100) + u128_le(50), [owner_sk])
    check("set_fees(100, 50) succeeds", ok, f"code={code}")
    ok, code, _, _ = call_ix("taxed_transfer", u128_le(cfg_id) + u128_le(ledger_id) + u128_le(bob_id) + u128_le(100_000), [alice_sk])
    check("taxed_transfer 100_000 ALICE->BOB succeeds", ok, f"code={code}")
    ok, code, ret, _ = call_ix("balance_of", u128_le(ledger_id) + u128_le(alice_id), [owner_sk])
    check("post-tax ALICE == 300_000", ok and ret_u128(ret) == 300_000, f"ok={ok} ret={ret_u128(ret)}")
    ok, code, ret, _ = call_ix("balance_of", u128_le(ledger_id) + u128_le(bob_id), [owner_sk])
    check("post-tax BOB == 178_500", ok and ret_u128(ret) == 178_500, f"ok={ok} ret={ret_u128(ret)}")
    ok, code, ret, _ = call_ix("balance_of", u128_le(ledger_id) + u128_le(treasury_id), [owner_sk])
    check("post-tax TREASURY == 1_000", ok and ret_u128(ret) == 1_000, f"ok={ok} ret={ret_u128(ret)}")
    ok, code, ret, _ = call_ix("get_fees_collected", u128_le(cfg_id), [owner_sk])
    check("get_fees_collected == 1_000", ok and ret_u128(ret) == 1_000, f"ok={ok} ret={ret_u128(ret)}")
    ok, code, ret, _ = call_ix("get_burned", u128_le(cfg_id), [owner_sk])
    check("post-tax get_burned == 20_500", ok and ret_u128(ret) == 20_500, f"ok={ok} ret={ret_u128(ret)}")
    ok, code, ret, _ = call_ix("get_supply", u128_le(cfg_id), [owner_sk])
    check("post-tax get_supply == 479_500", ok and ret_u128(ret) == 479_500, f"ok={ok} ret={ret_u128(ret)}")

    # 14. Exempt transfer (zero fee, zero burn)
    ok, code, _, _ = call_ix("exempt_transfer", u128_le(cfg_id) + u128_le(ledger_id) + u128_le(bob_id) + u128_le(1_000), [alice_sk])
    check("exempt_transfer before set_exempt rejected", not ok, f"got ok={ok} code={code}")
    ok, code, _, _ = call_ix("set_exempt", u128_le(cfg_id) + u128_le(ledger_id) + u128_le(alice_id) + u128_le(1), [owner_sk])
    check("set_exempt ALICE=true succeeds", ok, f"code={code}")
    ok, code, _, _ = call_ix("exempt_transfer", u128_le(cfg_id) + u128_le(ledger_id) + u128_le(bob_id) + u128_le(1_000), [alice_sk])
    check("exempt_transfer 1_000 ALICE->BOB succeeds", ok, f"code={code}")
    ok, code, ret, _ = call_ix("balance_of", u128_le(ledger_id) + u128_le(alice_id), [owner_sk])
    check("post-exempt ALICE == 299_000", ok and ret_u128(ret) == 299_000, f"ok={ok} ret={ret_u128(ret)}")
    ok, code, ret, _ = call_ix("balance_of", u128_le(ledger_id) + u128_le(bob_id), [owner_sk])
    check("post-exempt BOB == 179_500", ok and ret_u128(ret) == 179_500, f"ok={ok} ret={ret_u128(ret)}")
    ok, code, ret, _ = call_ix("get_supply", u128_le(cfg_id), [owner_sk])
    check("post-exempt get_supply still == 479_500", ok and ret_u128(ret) == 479_500, f"ok={ok} ret={ret_u128(ret)}")

    # 15. Permit with nonce replay protection & deadline check
    try:
        slot = rpc("getSlot", [{"commitment": "confirmed"}])
        now_ts = rpc("getBlockTime", [slot]) or int(time.time())
    except Exception:
        now_ts = int(time.time())
    ok, code, _, _ = call_ix(
        "permit",
        u128_le(cfg_id) + u128_le(ledger_id) + u128_le(alice_id) + u128_le(bob_id) + u128_le(7_777) + u128_le(0) + u128_le(1),
        [alice_sk],
    )
    check("permit expired deadline rejected", not ok, f"got ok={ok} code={code}")
    ok, code, _, _ = call_ix(
        "permit",
        u128_le(cfg_id) + u128_le(ledger_id) + u128_le(alice_id) + u128_le(bob_id) + u128_le(7_777) + u128_le(0) + u128_le(now_ts + 3600),
        [attacker_sk],
    )
    check("permit by wrong caller rejected", not ok, f"got ok={ok} code={code}")
    ok, code, _, _ = call_ix(
        "permit",
        u128_le(cfg_id) + u128_le(ledger_id) + u128_le(alice_id) + u128_le(bob_id) + u128_le(7_777) + u128_le(0) + u128_le(now_ts + 3600),
        [alice_sk],
    )
    check("permit valid succeeds", ok, f"code={code}")
    ok, code, ret, _ = call_ix("get_nonce", u128_le(ledger_id) + u128_le(alice_id), [owner_sk])
    check("get_nonce == 1", ok and ret_u128(ret) == 1, f"ok={ok} ret={ret_u128(ret)}")
    ok, code, ret, _ = call_ix("allowance_of", u128_le(ledger_id) + u128_le(alice_id) + u128_le(bob_id), [owner_sk])
    check("permit allowance_of == 7_777", ok and ret_u128(ret) == 7_777, f"ok={ok} ret={ret_u128(ret)}")
    ok, code, _, _ = call_ix(
        "permit",
        u128_le(cfg_id) + u128_le(ledger_id) + u128_le(alice_id) + u128_le(bob_id) + u128_le(9_999) + u128_le(0) + u128_le(now_ts + 3600),
        [alice_sk],
    )
    check("permit replay nonce=0 rejected", not ok, f"got ok={ok} code={code}")
    ok, code, _, _ = call_ix("invalidate_nonce", u128_le(cfg_id) + u128_le(ledger_id), [alice_sk])
    check("invalidate_nonce succeeds", ok, f"code={code}")
    ok, code, ret, _ = call_ix("get_nonce", u128_le(ledger_id) + u128_le(alice_id), [owner_sk])
    check("get_nonce == 2 after invalidate", ok and ret_u128(ret) == 2, f"ok={ok} ret={ret_u128(ret)}")
    ok, code, _, _ = call_ix(
        "permit",
        u128_le(cfg_id) + u128_le(ledger_id) + u128_le(alice_id) + u128_le(bob_id) + u128_le(9_999) + u128_le(1) + u128_le(now_ts + 3600),
        [alice_sk],
    )
    check("permit invalidated nonce=1 rejected", not ok, f"got ok={ok} code={code}")

    # 16. Blacklist & freeze
    ok, code, _, _ = call_ix("blacklist", u128_le(cfg_id) + u128_le(ledger_id) + u128_le(attacker_id), [guardian_sk])
    check("blacklist ATTACKER succeeds", ok, f"code={code}")
    ok, code, ret, _ = call_ix("is_blacklisted", u128_le(ledger_id) + u128_le(attacker_id), [owner_sk])
    check("is_blacklisted == 1", ok and ret_u128(ret) == 1, f"ok={ok} ret={ret_u128(ret)}")
    ok, code, _, _ = call_ix("transfer", u128_le(cfg_id) + u128_le(ledger_id) + u128_le(attacker_id) + u128_le(100), [alice_sk])
    check("transfer to blacklisted rejected", not ok, f"got ok={ok} code={code}")
    ok, code, _, _ = call_ix("unblacklist", u128_le(cfg_id) + u128_le(ledger_id) + u128_le(attacker_id), [owner_sk])
    check("unblacklist ATTACKER succeeds", ok, f"code={code}")
    ok, code, _, _ = call_ix("freeze", u128_le(cfg_id) + u128_le(ledger_id) + u128_le(alice_id), [guardian_sk])
    check("freeze ALICE succeeds", ok, f"code={code}")
    ok, code, ret, _ = call_ix("is_frozen", u128_le(ledger_id) + u128_le(alice_id), [owner_sk])
    check("is_frozen == 1", ok and ret_u128(ret) == 1, f"ok={ok} ret={ret_u128(ret)}")
    ok, code, _, _ = call_ix("transfer", u128_le(cfg_id) + u128_le(ledger_id) + u128_le(bob_id) + u128_le(100), [alice_sk])
    check("transfer from frozen rejected", not ok, f"got ok={ok} code={code}")
    ok, code, _, _ = call_ix("unfreeze", u128_le(cfg_id) + u128_le(ledger_id) + u128_le(alice_id), [owner_sk])
    check("unfreeze ALICE succeeds", ok, f"code={code}")

    # 17. Votes delegation (exact conservation, zero phantom votes)
    ok, code, ret, _ = call_ix("get_votes", u128_le(ledger_id) + u128_le(alice_id), [owner_sk])
    check("pre-delegate ALICE votes == 299_000", ok and ret_u128(ret) == 299_000, f"ok={ok} ret={ret_u128(ret)}")
    ok, code, ret, _ = call_ix("get_votes", u128_le(ledger_id) + u128_le(bob_id), [owner_sk])
    check("pre-delegate BOB votes == 179_500", ok and ret_u128(ret) == 179_500, f"ok={ok} ret={ret_u128(ret)}")
    ok, code, _, _ = call_ix("delegate_votes", u128_le(cfg_id) + u128_le(ledger_id) + u128_le(bob_id), [alice_sk])
    check("delegate_votes ALICE->BOB succeeds", ok, f"code={code}")
    ok, code, ret, _ = call_ix("get_delegate", u128_le(ledger_id) + u128_le(alice_id), [owner_sk])
    check("get_delegate(ALICE) == BOB", ok and ret_u128(ret) == bob_id, f"ok={ok} ret={ret_u128(ret)}")
    ok, code, ret, _ = call_ix("get_delegated_amount", u128_le(ledger_id) + u128_le(alice_id), [owner_sk])
    check("get_delegated_amount(ALICE) == 299_000", ok and ret_u128(ret) == 299_000, f"ok={ok} ret={ret_u128(ret)}")
    ok, code, ret, _ = call_ix("get_votes", u128_le(ledger_id) + u128_le(alice_id), [owner_sk])
    check("delegated ALICE votes == 0", ok and ret_u128(ret) == 0, f"ok={ok} ret={ret_u128(ret)}")
    ok, code, ret, _ = call_ix("get_votes", u128_le(ledger_id) + u128_le(bob_id), [owner_sk])
    check("delegated BOB votes == 478_500", ok and ret_u128(ret) == 478_500, f"ok={ok} ret={ret_u128(ret)}")
    ok, code, _, _ = call_ix("delegate_votes", u128_le(cfg_id) + u128_le(ledger_id) + u128_le(treasury_id), [alice_sk])
    check("double delegate_votes rejected", not ok, f"got ok={ok} code={code}")
    ok, code, _, _ = call_ix("transfer", u128_le(cfg_id) + u128_le(ledger_id) + u128_le(bob_id) + u128_le(1_000), [alice_sk])
    check("transfer while delegated rejected", not ok, f"got ok={ok} code={code}")
    ok, code, _, _ = call_ix("undelegate_votes", u128_le(cfg_id) + u128_le(ledger_id), [alice_sk])
    check("undelegate_votes ALICE succeeds", ok, f"code={code}")
    ok, code, ret, _ = call_ix("get_votes", u128_le(ledger_id) + u128_le(alice_id), [owner_sk])
    check("post-undelegate ALICE votes == 299_000", ok and ret_u128(ret) == 299_000, f"ok={ok} ret={ret_u128(ret)}")
    ok, code, ret, _ = call_ix("get_votes", u128_le(ledger_id) + u128_le(bob_id), [owner_sk])
    check("post-undelegate BOB votes == 179_500", ok and ret_u128(ret) == 179_500, f"ok={ok} ret={ret_u128(ret)}")

    # 18. Vesting schedule setup, release_vested, interval enforcement, revoke
    vest_extra = [(pubkey_bytes(bob_sk), False, False)]
    ok, code, _, _ = call_ix(
        "set_vesting_schedule",
        u128_le(cfg_id) + u128_le(sched_id) + u128_le(bob_id) + u128_le(1_000) + u128_le(3600),
        [owner_sk],
    )
    check("set_vesting_schedule succeeds", ok, f"code={code}")
    ok, code, _, _ = call_ix(
        "release_vested",
        u128_le(cfg_id) + u128_le(ledger_id) + u128_le(sched_id) + u128_le(400),
        [attacker_sk],
    )
    check("release_vested with <3 accounts rejected (Custom(1))", not ok and code == 1, f"got ok={ok} code={code}")
    ok, code, _, _ = call_ix(
        "release_vested",
        u128_le(cfg_id) + u128_le(ledger_id) + u128_le(sched_id) + u128_le(400),
        [attacker_sk],
        extra_accounts=vest_extra,
    )
    check("release_vested 400 (keeper) succeeds", ok, f"code={code}")
    ok, code, ret, _ = call_ix("get_vested_released", u128_le(sched_id), [owner_sk])
    check("get_vested_released == 400", ok and ret_u128(ret) == 400, f"ok={ok} ret={ret_u128(ret)}")
    ok, code, ret, _ = call_ix("balance_of", u128_le(ledger_id) + u128_le(treasury_id), [owner_sk])
    check("post-vest TREASURY == 600", ok and ret_u128(ret) == 600, f"ok={ok} ret={ret_u128(ret)}")
    ok, code, ret, _ = call_ix("balance_of", u128_le(ledger_id) + u128_le(bob_id), [owner_sk])
    check("post-vest BOB == 179_900", ok and ret_u128(ret) == 179_900, f"ok={ok} ret={ret_u128(ret)}")
    ok, code, _, _ = call_ix(
        "release_vested",
        u128_le(cfg_id) + u128_le(ledger_id) + u128_le(sched_id) + u128_le(600),
        [attacker_sk],
        extra_accounts=vest_extra,
    )
    check("release_vested before interval rejected", not ok, f"got ok={ok} code={code}")
    ok, code, _, _ = call_ix("revoke_vesting", u128_le(cfg_id) + u128_le(sched_id), [owner_sk])
    check("revoke_vesting succeeds", ok, f"code={code}")
    ok, code, _, _ = call_ix(
        "release_vested",
        u128_le(cfg_id) + u128_le(ledger_id) + u128_le(sched_id) + u128_le(1),
        [attacker_sk],
        extra_accounts=vest_extra,
    )
    check("release_vested after revoke rejected", not ok, f"got ok={ok} code={code}")

    # 18b. Short-interval vesting schedule: verify post-interval release succeeds live on Agave
    sched2_id = 2
    ok, code, _, _ = call_ix(
        "set_vesting_schedule",
        u128_le(cfg_id) + u128_le(sched2_id) + u128_le(bob_id) + u128_le(500) + u128_le(2),
        [owner_sk],
    )
    check("set_vesting_schedule (interval=2s) succeeds", ok, f"code={code}")
    ok, code, _, _ = call_ix(
        "release_vested",
        u128_le(cfg_id) + u128_le(ledger_id) + u128_le(sched2_id) + u128_le(200),
        [attacker_sk],
        extra_accounts=vest_extra,
    )
    check("release_vested #1 (interval=2s) succeeds", ok, f"code={code}")
    ok, code, _, _ = call_ix(
        "release_vested",
        u128_le(cfg_id) + u128_le(ledger_id) + u128_le(sched2_id) + u128_le(300),
        [attacker_sk],
        extra_accounts=vest_extra,
    )
    check("release_vested #2 immediate rejected", not ok, f"got ok={ok} code={code}")
    try:
        t0 = rpc("getBlockTime", [rpc("getSlot", [{"commitment": "confirmed"}])]) or int(time.time())
    except Exception:
        t0 = int(time.time())
    for _ in range(25):
        time.sleep(0.5)
        try:
            t_now = rpc("getBlockTime", [rpc("getSlot", [{"commitment": "confirmed"}])]) or int(time.time())
        except Exception:
            t_now = int(time.time())
        if t_now >= t0 + 3:
            break
    ok, code, _, logs = call_ix(
        "release_vested",
        u128_le(cfg_id) + u128_le(ledger_id) + u128_le(sched2_id) + u128_le(300),
        [attacker_sk],
        extra_accounts=vest_extra,
    )
    check("release_vested #2 after interval=2s succeeds", ok, f"code={code} logs={logs}")
    ok, code, ret, _ = call_ix("get_vested_released", u128_le(sched2_id), [owner_sk])
    check("sched2 get_vested_released == 500", ok and ret_u128(ret) == 500, f"ok={ok} ret={ret_u128(ret)}")
    ok, code, ret, _ = call_ix("balance_of", u128_le(ledger_id) + u128_le(treasury_id), [owner_sk])
    check("post-sched2 TREASURY == 100", ok and ret_u128(ret) == 100, f"ok={ok} ret={ret_u128(ret)}")
    ok, code, ret, _ = call_ix("balance_of", u128_le(ledger_id) + u128_le(bob_id), [owner_sk])
    check("post-sched2 BOB == 180_400", ok and ret_u128(ret) == 180_400, f"ok={ok} ret={ret_u128(ret)}")

    # 19. Remaining FullToken actions: approve/allowance/transfer_from, burn_from, roles/minter, set_treasury, rotate_guardian, propose_owner/accept_owner
    # 19a. Allowances & transfer_from (BOB approves ATTACKER for 500 -> +300 -> -200 = 600 -> transfer_from 400 -> 200 left)
    ok, code, _, _ = call_ix("approve", u128_le(cfg_id) + u128_le(ledger_id) + u128_le(attacker_id) + u128_le(500), [bob_sk])
    check("approve(BOB->ATTACKER, 500) succeeds", ok, f"code={code}")
    ok, code, _, _ = call_ix("increase_allowance", u128_le(cfg_id) + u128_le(ledger_id) + u128_le(attacker_id) + u128_le(300), [bob_sk])
    check("increase_allowance(+300) succeeds", ok, f"code={code}")
    ok, code, _, _ = call_ix("decrease_allowance", u128_le(cfg_id) + u128_le(ledger_id) + u128_le(attacker_id) + u128_le(200), [bob_sk])
    check("decrease_allowance(-200) succeeds", ok, f"code={code}")
    ok, code, ret, _ = call_ix("allowance_of", u128_le(ledger_id) + u128_le(bob_id) + u128_le(attacker_id), [owner_sk])
    check("allowance_of == 600", ok and ret_u128(ret) == 600, f"ok={ok} ret={ret_u128(ret)}")
    ok, code, _, _ = call_ix("transfer_from", u128_le(cfg_id) + u128_le(ledger_id) + u128_le(bob_id) + u128_le(treasury_id) + u128_le(400), [attacker_sk])
    check("transfer_from(400 BOB->TREASURY) succeeds", ok, f"code={code}")
    ok, code, ret, _ = call_ix("allowance_of", u128_le(ledger_id) + u128_le(bob_id) + u128_le(attacker_id), [owner_sk])
    check("post-transfer_from allowance_of == 200", ok and ret_u128(ret) == 200, f"ok={ok} ret={ret_u128(ret)}")
    # 19b. burn_from (ATTACKER burns 200 from BOB using remaining allowance)
    ok, code, _, _ = call_ix("burn_from", u128_le(cfg_id) + u128_le(ledger_id) + u128_le(bob_id) + u128_le(201), [attacker_sk])
    check("over-allowance burn_from rejected", not ok, f"got ok={ok} code={code}")
    ok, code, _, _ = call_ix("burn_from", u128_le(cfg_id) + u128_le(ledger_id) + u128_le(bob_id) + u128_le(200), [attacker_sk])
    check("burn_from(200 from BOB) succeeds", ok, f"code={code}")
    # 19c. Roles: add_minter -> role_mint -> remove_minter -> role_mint rejected
    ok, code, _, _ = call_ix("add_minter", u128_le(cfg_id) + u128_le(ledger_id) + u128_le(attacker_id), [owner_sk])
    check("add_minter(ATTACKER) succeeds", ok, f"code={code}")
    ok, code, _, _ = call_ix("role_mint", u128_le(cfg_id) + u128_le(ledger_id) + u128_le(bob_id) + u128_le(1_000), [attacker_sk])
    check("role_mint(1_000) by minter succeeds", ok, f"code={code}")
    ok, code, _, _ = call_ix("remove_minter", u128_le(cfg_id) + u128_le(ledger_id) + u128_le(attacker_id), [owner_sk])
    check("remove_minter(ATTACKER) succeeds", ok, f"code={code}")
    ok, code, _, _ = call_ix("role_mint", u128_le(cfg_id) + u128_le(ledger_id) + u128_le(bob_id) + u128_le(100), [attacker_sk])
    check("role_mint after remove_minter rejected", not ok, f"got ok={ok} code={code}")
    # 19d. set_treasury, rotate_guardian, 2-step ownership transfer (propose_owner / accept_owner)
    ok, code, _, _ = call_ix("set_treasury", u128_le(cfg_id) + u128_le(bob_id), [attacker_sk])
    check("set_treasury by attacker rejected", not ok, f"got ok={ok} code={code}")
    ok, code, _, _ = call_ix("set_treasury", u128_le(cfg_id) + u128_le(bob_id), [owner_sk])
    check("set_treasury by owner succeeds", ok, f"code={code}")
    ok, code, _, _ = call_ix("rotate_guardian", u128_le(cfg_id) + u128_le(alice_id), [owner_sk])
    check("rotate_guardian(ALICE) succeeds", ok, f"code={code}")
    ok, code, _, _ = call_ix("propose_owner", u128_le(cfg_id) + u128_le(bob_id), [attacker_sk])
    check("propose_owner by attacker rejected", not ok, f"got ok={ok} code={code}")
    ok, code, _, _ = call_ix("propose_owner", u128_le(cfg_id) + u128_le(bob_id), [owner_sk])
    check("propose_owner(BOB) succeeds", ok, f"code={code}")
    ok, code, _, _ = call_ix("accept_owner", u128_le(cfg_id), [attacker_sk])
    check("accept_owner by attacker rejected", not ok, f"got ok={ok} code={code}")
    ok, code, _, _ = call_ix("accept_owner", u128_le(cfg_id), [bob_sk])
    check("accept_owner by BOB succeeds", ok, f"code={code}")

    # 20. Truncated ix_data -> Custom(9)
    ok, code, _, _ = call_ix("mint", b"\x01\x02\x03", [owner_sk])
    check("truncated ix_data rejected (Custom(9))", not ok and code == 9, f"got ok={ok} code={code}")

    return passed, failed


def test_standalone_module_live(mod_stem, payer_sk, payer_kp, admin_sk, alice_sk, bob_sk, guardian_sk, treasury_sk, tmp_dir):
    so_path = os.path.join(ROOT, f"out/token_suite_sbf/{mod_stem}.so")
    idl_path = os.path.join(ROOT, f"out/token_suite/{mod_stem}.idl.json")
    with open(idl_path) as f:
        idl = json.load(f)
    discs = {ix["name"]: ix["discriminant"] for ix in idl["instructions"]}
    prog_kp = os.path.join(tmp_dir, f"prog_{mod_stem}.json")
    subprocess.check_call([SOLANA_KEYGEN, "new", "--no-bip39-passphrase", "-s", "-o", prog_kp], stdout=subprocess.DEVNULL)
    prog_pk = pubkey_bytes(load_keypair(prog_kp))
    deploy_so(so_path, prog_kp, payer_kp)

    state_sk = SigningKey.generate()
    create_program_account(payer_sk, state_sk, prog_pk, 16384)
    state_pk = pubkey_bytes(state_sk)

    admin_id = hash_pubkey_128(pubkey_bytes(admin_sk))
    alice_id = hash_pubkey_128(pubkey_bytes(alice_sk))
    bob_id = hash_pubkey_128(pubkey_bytes(bob_sk))
    guard_id = hash_pubkey_128(pubkey_bytes(guardian_sk))
    treas_id = hash_pubkey_128(pubkey_bytes(treasury_sk))

    passed = 0
    failed = 0

    def chk(name, cond, detail=""):
        nonlocal passed, failed
        if cond:
            passed += 1
        else:
            failed += 1
            print(f"  [FAIL] {mod_stem}: {name} ({detail})")

    def ret_u128(raw):
        return int.from_bytes(raw[:16], "little") if raw and len(raw) >= 16 else -1

    def cix(name, data, signers, extra=None):
        metas = [(state_pk, False, True)]
        for s in signers:
            metas.append((pubkey_bytes(s), True, False))
        if extra:
            metas.extend(extra)
        # Ensure min_accounts satisfied for multi-record actions (use distinct dummy pubkeys)
        return build_and_send_tx([payer_sk] + signers, [(prog_pk, metas, bytes([discs[name]]) + data)], fee_payer=payer_sk)

    def pad(signers, n):
        extra = []
        while 1 + len(signers) + len(extra) < n:
            extra.append((pubkey_bytes(SigningKey.generate()), False, False))
        return extra

    if mod_stem == "erc20core":
        ok, _, _, _ = cix("init", u128_le(1) + u128_le(admin_id), [admin_sk])
        chk("init", ok)
        ok, _, _, _ = cix("mint", u128_le(1) + u128_le(2) + u128_le(alice_id) + u128_le(1000), [admin_sk])
        chk("mint", ok)
        ok, _, _, _ = cix("transfer", u128_le(2) + u128_le(bob_id) + u128_le(300), [alice_sk])
        chk("transfer", ok)
        ok, _, _, _ = cix("approve", u128_le(2) + u128_le(bob_id) + u128_le(200), [alice_sk])
        chk("approve", ok)
        ok, _, _, _ = cix("increase_allowance", u128_le(2) + u128_le(bob_id) + u128_le(100), [alice_sk])
        chk("increase_allowance", ok)
        ok, _, _, _ = cix("decrease_allowance", u128_le(2) + u128_le(bob_id) + u128_le(50), [alice_sk])
        chk("decrease_allowance", ok)
        ok, _, _, _ = cix("transfer_from", u128_le(2) + u128_le(alice_id) + u128_le(bob_id) + u128_le(150), [bob_sk])
        chk("transfer_from", ok)
        ok, _, r, _ = cix("balance_of", u128_le(2) + u128_le(alice_id), [admin_sk])
        chk("balance_of(ALICE)==550", ok and ret_u128(r) == 550, f"ret={ret_u128(r)}")
        ok, _, r, _ = cix("allowance_of", u128_le(2) + u128_le(alice_id) + u128_le(bob_id), [admin_sk])
        chk("allowance_of==100", ok and ret_u128(r) == 100, f"ret={ret_u128(r)}")
        ok, _, r, _ = cix("get_total_supply", u128_le(1), [admin_sk])
        chk("get_total_supply==1000", ok and ret_u128(r) == 1000, f"ret={ret_u128(r)}")
    elif mod_stem == "cappedtoken":
        ok, _, _, _ = cix("init", u128_le(1) + u128_le(admin_id) + u128_le(500), [admin_sk])
        chk("init", ok)
        ok, _, _, _ = cix("mint_capped", u128_le(1) + u128_le(2) + u128_le(alice_id) + u128_le(400), [admin_sk])
        chk("mint_capped(400)", ok)
        ok, _, _, _ = cix("mint_capped", u128_le(1) + u128_le(2) + u128_le(alice_id) + u128_le(101), [admin_sk])
        chk("overcap rejected", not ok)
        ok, _, _, _ = cix("transfer_capped", u128_le(2) + u128_le(bob_id) + u128_le(100), [alice_sk])
        chk("transfer_capped", ok)
        ok, _, r, _ = cix("remaining_supply", u128_le(1), [admin_sk])
        chk("remaining_supply==100", ok and ret_u128(r) == 100, f"ret={ret_u128(r)}")
        ok, _, r, _ = cix("get_max_supply", u128_le(1), [admin_sk])
        chk("get_max_supply==500", ok and ret_u128(r) == 500, f"ret={ret_u128(r)}")
    elif mod_stem == "burnabletoken":
        ok, _, _, _ = cix("init", u128_le(1) + u128_le(admin_id), [admin_sk])
        chk("init", ok)
        ok, _, _, _ = cix("mint", u128_le(1) + u128_le(2) + u128_le(alice_id) + u128_le(500), [admin_sk])
        chk("mint", ok)
        ok, _, _, _ = cix("burn", u128_le(1) + u128_le(2) + u128_le(100), [alice_sk])
        chk("burn(100)", ok)
        ok, _, _, _ = cix("approve", u128_le(2) + u128_le(bob_id) + u128_le(150), [alice_sk])
        chk("approve(150)", ok)
        ok, _, _, _ = cix("burn_from", u128_le(1) + u128_le(2) + u128_le(alice_id) + u128_le(150), [bob_sk])
        chk("burn_from(150)", ok)
        ok, _, r, _ = cix("get_total_burned", u128_le(1), [admin_sk])
        chk("get_total_burned==250", ok and ret_u128(r) == 250, f"ret={ret_u128(r)}")
        ok, _, r, _ = cix("balance_of", u128_le(2) + u128_le(alice_id), [admin_sk])
        chk("balance_of==250", ok and ret_u128(r) == 250, f"ret={ret_u128(r)}")
    elif mod_stem == "pausabletoken":
        ok, _, _, _ = cix("init", u128_le(1) + u128_le(admin_id) + u128_le(guard_id), [admin_sk])
        chk("init", ok)
        ok, _, _, _ = cix("pause", u128_le(1), [guardian_sk])
        chk("pause", ok)
        ok, _, r, _ = cix("is_paused", u128_le(1), [admin_sk])
        chk("is_paused==1", ok and ret_u128(r) == 1, f"ret={ret_u128(r)}")
        ok, _, _, _ = cix("unpause", u128_le(1), [admin_sk])
        chk("unpause", ok)
        ok, _, _, _ = cix("rotate_guardian", u128_le(1) + u128_le(alice_id), [admin_sk])
        chk("rotate_guardian", ok)
        ok, _, _, _ = cix("propose_owner", u128_le(1) + u128_le(bob_id), [admin_sk])
        chk("propose_owner", ok)
        ok, _, _, _ = cix("accept_owner", u128_le(1), [bob_sk])
        chk("accept_owner", ok)
    elif mod_stem == "accesstoken":
        ok, _, _, _ = cix("init", u128_le(1) + u128_le(admin_id), [admin_sk])
        chk("init", ok)
        ok, _, _, _ = cix("add_minter", u128_le(1) + u128_le(2) + u128_le(alice_id), [admin_sk])
        chk("add_minter", ok)
        ok, _, r, _ = cix("is_minter", u128_le(2) + u128_le(alice_id), [admin_sk])
        chk("is_minter==1", ok and ret_u128(r) == 1, f"ret={ret_u128(r)}")
        ok, _, _, _ = cix("role_mint", u128_le(1) + u128_le(2) + u128_le(alice_id) + u128_le(500), [alice_sk])
        chk("role_mint", ok)
        ok, _, _, _ = cix("blacklist", u128_le(1) + u128_le(2) + u128_le(bob_id), [admin_sk])
        chk("blacklist", ok)
        ok, _, _, _ = cix("safe_transfer", u128_le(2) + u128_le(bob_id) + u128_le(10), [alice_sk])
        chk("safe_transfer to blacklisted rejected", not ok)
        ok, _, _, _ = cix("unblacklist", u128_le(1) + u128_le(2) + u128_le(bob_id), [admin_sk])
        chk("unblacklist", ok)
        ok, _, _, _ = cix("freeze", u128_le(1) + u128_le(2) + u128_le(alice_id), [admin_sk])
        chk("freeze", ok)
        ok, _, _, _ = cix("safe_transfer", u128_le(2) + u128_le(bob_id) + u128_le(10), [alice_sk])
        chk("safe_transfer from frozen rejected", not ok)
        ok, _, _, _ = cix("unfreeze", u128_le(1) + u128_le(2) + u128_le(alice_id), [admin_sk])
        chk("unfreeze", ok)
        ok, _, _, _ = cix("safe_transfer", u128_le(2) + u128_le(bob_id) + u128_le(100), [alice_sk])
        chk("safe_transfer", ok)
        ok, _, _, _ = cix("remove_minter", u128_le(1) + u128_le(2) + u128_le(alice_id), [admin_sk])
        chk("remove_minter", ok)
    elif mod_stem == "taxabletoken":
        ok, _, _, _ = cix("init", u128_le(1) + u128_le(admin_id) + u128_le(treas_id), [admin_sk])
        chk("init", ok)
        ok, _, _, _ = cix("mint", u128_le(1) + u128_le(2) + u128_le(alice_id) + u128_le(10000), [admin_sk])
        chk("mint", ok)
        ok, _, _, _ = cix("set_fees", u128_le(1) + u128_le(100) + u128_le(50), [admin_sk])
        chk("set_fees", ok)
        ok, _, _, _ = cix("taxed_transfer", u128_le(1) + u128_le(2) + u128_le(bob_id) + u128_le(1000), [alice_sk])
        chk("taxed_transfer", ok)
        ok, _, r, _ = cix("get_fees_collected", u128_le(1), [admin_sk])
        chk("get_fees_collected==10", ok and ret_u128(r) == 10, f"ret={ret_u128(r)}")
        ok, _, _, _ = cix("set_exempt", u128_le(1) + u128_le(2) + u128_le(alice_id) + u128_le(1), [admin_sk])
        chk("set_exempt", ok)
        ok, _, _, _ = cix("exempt_transfer", u128_le(1) + u128_le(2) + u128_le(bob_id) + u128_le(500), [alice_sk])
        chk("exempt_transfer", ok)
        ok, _, r, _ = cix("balance_of", u128_le(2) + u128_le(bob_id), [admin_sk])
        chk("balance_of(BOB)==1485", ok and ret_u128(r) == 1485, f"ret={ret_u128(r)}")
    elif mod_stem == "permittoken":
        ok, _, _, _ = cix("init", u128_le(1) + u128_le(admin_id) + u128_le(1), [admin_sk])
        chk("init", ok)
        now_ts = int(time.time())
        ok, _, _, _ = cix("permit", u128_le(2) + u128_le(alice_id) + u128_le(bob_id) + u128_le(777) + u128_le(0) + u128_le(now_ts + 3600), [alice_sk])
        chk("permit", ok)
        ok, _, r, _ = cix("allowance_of", u128_le(2) + u128_le(alice_id) + u128_le(bob_id), [admin_sk])
        chk("allowance_of==777", ok and ret_u128(r) == 777, f"ret={ret_u128(r)}")
        ok, _, _, _ = cix("invalidate_nonce", u128_le(2), [alice_sk])
        chk("invalidate_nonce", ok)
        ok, _, r, _ = cix("get_nonce", u128_le(2) + u128_le(alice_id), [admin_sk])
        chk("get_nonce==2", ok and ret_u128(r) == 2, f"ret={ret_u128(r)}")
    elif mod_stem == "votestoken":
        ok, _, _, _ = cix("init", u128_le(1) + u128_le(admin_id), [admin_sk])
        chk("init", ok)
        ok, _, _, _ = cix("mint", u128_le(1) + u128_le(2) + u128_le(alice_id) + u128_le(500), [admin_sk])
        chk("mint", ok)
        ok, _, _, _ = cix("delegate_votes", u128_le(1) + u128_le(2) + u128_le(bob_id), [alice_sk])
        chk("delegate_votes", ok)
        ok, _, r, _ = cix("get_votes", u128_le(2) + u128_le(bob_id), [admin_sk])
        chk("BOB votes==500", ok and ret_u128(r) == 500, f"ret={ret_u128(r)}")
        ok, _, _, _ = cix("undelegate_votes", u128_le(1) + u128_le(2), [alice_sk])
        chk("undelegate_votes", ok)
        ok, _, _, _ = cix("transfer_votes", u128_le(2) + u128_le(bob_id) + u128_le(200), [alice_sk])
        chk("transfer_votes", ok)
        ok, _, r, _ = cix("get_votes", u128_le(2) + u128_le(alice_id), [admin_sk])
        chk("ALICE votes==300", ok and ret_u128(r) == 300, f"ret={ret_u128(r)}")
    elif mod_stem == "snapshottoken":
        ok, _, _, _ = cix("init", u128_le(1) + u128_le(admin_id), [admin_sk])
        chk("init", ok)
        ok, _, _, _ = cix("mint", u128_le(1) + u128_le(2) + u128_le(alice_id) + u128_le(1000), [admin_sk])
        chk("mint", ok)
        ok, _, _, _ = cix("take_snapshot", u128_le(1) + u128_le(2), [admin_sk])
        chk("take_snapshot", ok)
        ok, _, _, _ = cix("record_balance_snapshot", u128_le(1) + u128_le(2) + u128_le(alice_id), [admin_sk])
        chk("record_balance_snapshot", ok)
        ok, _, r, _ = cix("current_snapshot_id", u128_le(1), [admin_sk])
        chk("current_snapshot_id==1", ok and ret_u128(r) == 1, f"ret={ret_u128(r)}")
        ok, _, r, _ = cix("get_supply_at", u128_le(2) + u128_le(1), [admin_sk])
        chk("get_supply_at==1000", ok and ret_u128(r) == 1000, f"ret={ret_u128(r)}")
        ok, _, r, _ = cix("get_balance_at", u128_le(2) + u128_le(1) + u128_le(alice_id), [admin_sk])
        chk("get_balance_at==1000", ok and ret_u128(r) == 1000, f"ret={ret_u128(r)}")
    elif mod_stem == "vestingtoken":
        ok, _, _, _ = cix("init", u128_le(1) + u128_le(admin_id) + u128_le(bob_id) + u128_le(500) + u128_le(3600), [admin_sk])
        chk("init", ok)
        ok, _, _, _ = cix("fund_pool", u128_le(1) + u128_le(500), [admin_sk])
        chk("fund_pool", ok)
        ok, _, _, _ = cix("release_vested", u128_le(1) + u128_le(2) + u128_le(200), [bob_sk], extra=pad([bob_sk], 2))
        chk("release_vested(200)", ok)
        ok, _, r, _ = cix("get_released", u128_le(1), [admin_sk])
        chk("get_released==200", ok and ret_u128(r) == 200, f"ret={ret_u128(r)}")
        ok, _, r, _ = cix("balance_of", u128_le(2) + u128_le(bob_id), [admin_sk])
        chk("balance_of(BOB)==200", ok and ret_u128(r) == 200, f"ret={ret_u128(r)}")
        ok, _, _, _ = cix("revoke_schedule", u128_le(1), [admin_sk])
        chk("revoke_schedule", ok)
        ok, _, _, _ = cix("release_vested", u128_le(1) + u128_le(2) + u128_le(1), [bob_sk], extra=pad([bob_sk], 2))
        chk("post-revoke release rejected", not ok)

    return passed, failed


def main():
    with tempfile.TemporaryDirectory(prefix="zork_token_sol_") as tmp:
        ledger_dir = os.path.join(tmp, "ledger")
        payer_kp = os.path.join(tmp, "payer.json")
        prog_ll_kp = os.path.join(tmp, "prog_ll.json")
        prog_rs_kp = os.path.join(tmp, "prog_rs.json")
        for kp in (payer_kp, prog_ll_kp, prog_rs_kp):
            subprocess.check_call([SOLANA_KEYGEN, "new", "--no-bip39-passphrase", "-s", "-o", kp], stdout=subprocess.DEVNULL)

        payer_sk = load_keypair(payer_kp)
        prog_ll_pk = pubkey_bytes(load_keypair(prog_ll_kp))
        prog_rs_pk = pubkey_bytes(load_keypair(prog_rs_kp))

        ll_so = os.path.join(ROOT, "out/token_suite_sbf/fulltoken.so")
        rs_path = os.path.join(ROOT, "out/token_suite/fulltoken.rs")
        idl_path = os.path.join(ROOT, "out/token_suite/fulltoken.idl.json")
        assert os.path.exists(ll_so), f"missing {ll_so}"
        print("[build] Compiling fulltoken.rs via cargo-build-sbf...")
        rs_so = compile_rs_to_sbf_so(rs_path, tmp, "fulltoken")
        print(f"[build] RS .so built: {rs_so} ({os.path.getsize(rs_so)} bytes)")

        with open(idl_path) as f:
            idl = json.load(f)

        val_proc = subprocess.Popen(
            [
                SOLANA_VALIDATOR,
                "--reset",
                "--ledger", ledger_dir,
                "--rpc-port", str(RPC_PORT),
                "--faucet-port", str(FAUCET_PORT),
                "--quiet",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            wait_ready()
            subprocess.check_call(
                [SOLANA_CLI, "airdrop", "100", b58encode(pubkey_bytes(payer_sk)), "--url", RPC_URL],
                stdout=subprocess.DEVNULL,
            )
            deploy_so(ll_so, prog_ll_kp, payer_kp)
            deploy_so(rs_so, prog_rs_kp, payer_kp)

            owner_sk = SigningKey.generate()
            guardian_sk = SigningKey.generate()
            treasury_sk = SigningKey.generate()
            alice_sk = SigningKey.generate()
            bob_sk = SigningKey.generate()
            attacker_sk = SigningKey.generate()

            p1, f1 = test_fulltoken_live("FullToken .ll SBPF v3", prog_ll_pk, payer_sk, owner_sk, guardian_sk, treasury_sk, alice_sk, bob_sk, attacker_sk, idl)
            print(f"[FullToken .ll SBPF v3] {p1}/{p1 + f1} PASS, {f1} FAIL")

            p2, f2 = test_fulltoken_live("FullToken .rs SBF", prog_rs_pk, payer_sk, owner_sk, guardian_sk, treasury_sk, alice_sk, bob_sk, attacker_sk, idl)
            print(f"[FullToken .rs SBF]     {p2}/{p2 + f2} PASS, {f2} FAIL")

            mod_stems = [
                "erc20core", "cappedtoken", "burnabletoken", "pausabletoken", "accesstoken",
                "taxabletoken", "permittoken", "votestoken", "snapshottoken", "vestingtoken",
            ]
            mp, mf = 0, 0
            for stem in mod_stems:
                sp, sf = test_standalone_module_live(stem, payer_sk, payer_kp, owner_sk, alice_sk, bob_sk, guardian_sk, treasury_sk, tmp)
                print(f"  [sub-module {stem:14s}] {sp}/{sp + sf} PASS, {sf} FAIL")
                mp += sp
                mf += sf

            total_fail = f1 + f2 + mf
            print(f"\nSOLANA TOTAL: {p1 + p2 + mp} PASS, {total_fail} FAIL")
            sys.exit(0 if total_fail == 0 else 1)
        finally:
            val_proc.terminate()
            try:
                val_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                val_proc.kill()


if __name__ == "__main__":
    main()
