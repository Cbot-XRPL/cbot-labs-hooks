# AMM v2 (factory builds): XAH ⇄ token and token ⇄ token pool hooks

The newest, fully tested builds of the [amm-v2](../amm-v2/) constant-product pool. These are the builds
the onexah.io **Liquidity Factory** installs on new pools. There are two builds, one per pair type:

| Pair | Hook hash | Binary | Source |
|---|---|---|---|
| **XAH ⇄ token** | `E610750B6730F84AF3063BFDA857618D238A25F1FDEA9D61FB07F717850F2F5D` | [`hook/amm-v2-factory-floor.wasm`](hook/amm-v2-factory-floor.wasm) (64,247 B) | [`hook/amm-v2-factory-floor.c`](hook/amm-v2-factory-floor.c) |
| **token ⇄ token** (IOU/IOU, base token on the X side) | `960FA17E9BB50DF5ED4DF73E198BAFCAB1CCD557D23AC752D3D045B577CF8340` | [`hook/amm-v2-factory-iou-claim.wasm`](hook/amm-v2-factory-iou-claim.wasm) (44,872 B) | [`hook/amm-v2-factory-iou-claim.c`](hook/amm-v2-factory-iou-claim.c) |

| | |
|---|---|
| Namespace | `sha256("amm-v2-hook")`, the same as amm-v2 |
| `HookOn` | fires on `Payment` (0), `Remit` (95) and `Invoke` (99) |
| Lineage | the `CC8B4BFD` amm-v2 line (same-ledger owed counters) + the factory's sqrt bootstrap and `MINIMUM_LIQUIDITY` lock |
| Governance | none: factory pools are not DAO-governed. Config changes are admin-only, and a blackholed pool's admin is the pool itself |

These builds are for **new** pools. The three onexah.io main pools (XAH/EVR, XAH/XXX, XAH/RVN) are blackholed
and keep running [amm-v2 `CC8B4BFD`](../amm-v2/).

## What changed vs amm-v2 `CC8B4BFD`

- **Reserve-floor accounting.** The XAH-yield reconcile keeps the account reserve out of the pool's
  tradeable XAH. It read `OwnerCount` from slot 9 *after* `slot_subfield(9, sfBalance, 9)` had overwritten that
  slot, so the read failed and the floor was a constant 1 XAH, whatever objects the pool owned.
  The floor is now `base + increment × OwnerCount`, with both values read from the ledger's FeeSettings object.
- **Payout-time headroom.** A payout may use the pool's free XAH minus 8 reserve increments. That covers the
  offers, trust lines and fees that the command's own emitted transactions add before the payout applies. A withdrawal
  that would go beyond this books the excess to the LP's claim instead of emitting a Payment the
  account cannot fund.
- **Claims for payouts that fail.** A pool payout (XAH Payment or token Remit) that applies as a `tec` can fail because of
  DepositAuth, a frozen or NoRipple line, an issuer hook, or no XAH for a new line. It is now credited to the payee in the callback
  (state key `0x06 ‖ payee`, totals at `0x07`, both excluded from the reserves) instead of being
  absorbed as LP yield by the next command. The payee collects with an **`Invoke` carrying `CMD=CLAIM`**.
  A claim that fails again is simply re-credited.
- **XAH fee float (token ⇄ token build).** An IOU/IOU pool pays its emit fees and any new-line reserve
  from a small XAH float. `REM` / `SWAP` / `CLAIM` refuse atomically while the float is below
  `base + increment × (OwnerCount + 8)`. Anyone can top it up with a plain XAH Payment (no `CMD`), and it never
  touches the reserves.
- **The EXEC governance path is removed** (factory pools are not DAO-governed). `CFGSET` / `CFGRESET` /
  `DBPSUPD` stay admin-only, and `CMD=EXEC` is now an unknown command.

## Tests

Run on the exact binaries above:

- **hookz unit suites:** reserve floor **32/32** and claims **6/6** (the regressions fail on the previous
  factory builds). The inherited same-ledger owed suites pass. The amm-v2 owed-regression suite run against these
  builds passes 75/78, and the 3 failures are its EXEC tests, which is expected now that EXEC is removed.
- **Testnet:** IOU/IOU battle **58/58**, factory battle **81/81**, reserve-floor A/B vs the previous
  build **20/20**, IOU claim A/B **22/22**, full factory test plan **102/102**.

## Install parameters

These are the same names as amm-v2 (see [its table](../amm-v2/README.md#install-parameters)):
`CUR`, `ISSUER`, `AMM_LP_CUR`, `FEEBPS`, `MINXAH`, `MINIOU`, `DAO_BPS`, `DAO_DEST`, `DAO_MIN`, `ADMIN`,
`CORENS`, `FEECCY` and the four `MAX_*` caps (0 = uncapped). A hook takes at most 16 parameters, so on the
**token ⇄ token** build `BASE_CUR` (40 hex) and `BASE_ISS` (account ID) name the base token and
replace the four `MAX_*` caps (absent = uncapped). On this build, the X-side amounts are base-token micro-units.

There is no standalone installer here. Factory pools are made by the onexah.io Liquidity Factory
wizard: pool account, setup fee, SetHook, trust lines, seed liquidity, then optional blackhole and registration. If you
install a build by hand, use the amm-v2 installer's flow as the model, run it on testnet first, and check
the slot-0 hash on chain afterwards.

## Verify

```bash
node -e "const c=require('crypto'),fs=require('fs');for(const f of process.argv.slice(1))console.log(c.createHash('sha512').update(fs.readFileSync(f)).digest('hex').slice(0,64).toUpperCase(),f)" hook/amm-v2-factory-floor.wasm hook/amm-v2-factory-iou-claim.wasm
# → E610750B…850F2F5D  and  960FA17E…77CF8340
```

The binaries are built with the reproducible `hook-repro` recipe `buildbox-2026-10`
(`CLANG_OPT=-O3 WASMOPT=builder2025 STAGES=opt,clean`); see [`BUILDING-HOOKS.md`](../../../BUILDING-HOOKS.md).
The sources were compiled with **LF** line endings: sha256 `93831efb…ed9c9de3` (floor) and
`b1015a52…ef84bebf` (iou-claim). The sources use `__LINE__` rollback codes, so a checkout that turns
them into CRLF, or any edit at all, builds a different hash.

## Safety stance

Non-custodial: the pool account holds the reserves and only its hook moves them, in response to
commands from the party whose value is moving. Read the code, test on testnet, verify the hash on
chain. Not financial advice; use at your own risk.
