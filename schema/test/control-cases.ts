/**
 * Named cases for schema 1.7 (account configuration, control binding) and imported deny lists; both engines run
 * them (see the engine parity test).
 */
import { EMPTY_STATE, type AccountConfigKind, type Environment, type Intent, type Policy } from "../src";
import { ACCOUNT, NOW, RECIPIENT, ROUTER, USDG, env, intent, spendPolicy, swapSim } from "./spend-cases";

const FP = "0x" + "ab".repeat(32);
const RESOLVER_A = "0x7b9F2Ef16eAEa276eE9f2884A22A1b33A470c959" as const;
const GENESIS = "0xB3D33Af2cE8cE0792942B487E2213ac665DD83E2" as const;
const FP2 = "0x" + "cd".repeat(32);
const word = (a: string) => a.slice(2).toLowerCase().padStart(64, "0");

/** The account allowlists itself with every Safe configuration selector, so only PS_SAFE_001 decides. */
const selfPolicy = (allow: AccountConfigKind[] | null): Policy => {
  const p = spendPolicy(null);
  const self = { address: ACCOUNT as Policy["account"]["address"], selectors: ["0x610b5925", "0xe19a9dd9", "0xf08a0323", "0xe318b52b", "0x0d582f13", "0x694e80c3", "0xe068df37"] as `0x${string}`[], require_verified_code: false };
  const out: Policy = { ...p, schema_version: "1.7", contracts: { ...p.contracts, allowlist: [...p.contracts.allowlist, self] } };
  if (allow !== null) out.account_config = { allow };
  return out;
};
const selfCall = (selector: string): Intent => ({ ...intent(ACCOUNT, ""), data: `${selector}${word(RECIPIENT)}` as Intent["data"] });

const bound = (): Policy => ({
  ...spendPolicy(null),
  schema_version: "1.7",
  control_binding: { resolver: RESOLVER_A, token: GENESIS, token_id: "1", fingerprint: FP as `0x${string}` },
});
const ctl = (e: Environment, fp: string | null, guarded = true, age = 5): Environment => ({
  ...e,
  control: fp === null ? null : { root: ACCOUNT as `0x${string}`, fingerprint: fp as `0x${string}`, guarded, observed_at: NOW - age },
});

const feed = (e: Environment, list: string[]): Environment => ({ ...e, deny_feed: list });
const transfer = (to: string): Intent => ({ ...intent(USDG, ""), data: `0xa9059cbb${word(to)}${"0".repeat(63)}1` as Intent["data"] });
const POISON = "0x9999999999999999999999999999999999999990";

export interface ControlCase { name: string; policy: Policy; intent: Intent; env: Environment; decision: string; code: string | null }
export const CONTROL_CASES: ControlCase[] = [
  // Account configuration (PS_SAFE_001).
  { name: "enableModule on the account itself is denied without account_config", policy: selfPolicy(null), intent: selfCall("0x610b5925"), env: env(null), decision: "DENY", code: "PS_SAFE_001" },
  { name: "setGuard is denied when only modules are allowed", policy: selfPolicy(["modules"]), intent: selfCall("0xe19a9dd9"), env: env(null), decision: "DENY", code: "PS_SAFE_001" },
  { name: "setFallbackHandler is denied without account_config", policy: selfPolicy(null), intent: selfCall("0xf08a0323"), env: env(null), decision: "DENY", code: "PS_SAFE_001" },
  { name: "swapOwner is denied without account_config", policy: selfPolicy([]), intent: selfCall("0xe318b52b"), env: env(null), decision: "DENY", code: "PS_SAFE_001" },
  { name: "addOwnerWithThreshold needs both owners and threshold", policy: selfPolicy(["owners"]), intent: selfCall("0x0d582f13"), env: env(null), decision: "DENY", code: "PS_SAFE_001" },
  { name: "changeThreshold is denied without account_config", policy: selfPolicy(null), intent: selfCall("0x694e80c3"), env: env(null), decision: "DENY", code: "PS_SAFE_001" },
  { name: "setModuleGuard counts as a guard change", policy: selfPolicy(["modules"]), intent: selfCall("0xe068df37"), env: env(null), decision: "DENY", code: "PS_SAFE_001" },
  { name: "enableModule is allowed when the policy lists modules", policy: selfPolicy(["modules"]), intent: selfCall("0x610b5925"), env: env(null), decision: "ALLOW", code: null },
  { name: "addOwnerWithThreshold is allowed with owners and threshold", policy: selfPolicy(["owners", "threshold"]), intent: selfCall("0x0d582f13"), env: env(null), decision: "ALLOW", code: null },
  { name: "the same selector on another contract is not a configuration change", policy: selfPolicy(null), intent: { ...intent(ROUTER, "0x610b5925") }, env: env(null), decision: "DENY", code: "PS_METHOD_001" },
  // Control binding (PS_CONTROL_001).
  { name: "unbound policy: control is not read", policy: spendPolicy(null), intent: intent(ROUTER, "0x04e45aaf"), env: env(swapSim(5)), decision: "ALLOW", code: null },
  { name: "bound policy, same fingerprint: decides as usual", policy: bound(), intent: intent(ROUTER, "0x04e45aaf"), env: ctl(env(swapSim(5)), FP), decision: "ALLOW", code: null },
  { name: "bound policy, fingerprint changed (sale): denied", policy: bound(), intent: intent(ROUTER, "0x04e45aaf"), env: ctl(env(swapSim(5)), FP2), decision: "DENY", code: "PS_CONTROL_001" },
  { name: "bound policy, unguarded path: denied", policy: bound(), intent: intent(ROUTER, "0x04e45aaf"), env: ctl(env(swapSim(5)), FP, false), decision: "DENY", code: "PS_CONTROL_001" },
  { name: "bound policy, resolver unreadable: fails closed", policy: bound(), intent: intent(ROUTER, "0x04e45aaf"), env: ctl(env(swapSim(5)), null), decision: "DENY", code: "PS_STATE_001" },
  { name: "bound policy, control read too old: fails closed", policy: bound(), intent: intent(ROUTER, "0x04e45aaf"), env: ctl(env(swapSim(5)), FP, true, 61), decision: "DENY", code: "PS_STATE_001" },
  { name: "bound policy, no control input at all: fails closed", policy: bound(), intent: intent(ROUTER, "0x04e45aaf"), env: env(swapSim(5)), decision: "DENY", code: "PS_STATE_001" },
  // Imported deny lists (PS_POLICY_003).
  { name: "a token transfer to a listed poisoner is denied", policy: spendPolicy(null), intent: transfer(POISON), env: feed(env(null), [POISON.toUpperCase().replace("0X", "0x")]), decision: "DENY", code: "PS_POLICY_003" },
  { name: "ETH to a listed address is denied before the allowlist", policy: spendPolicy(null), intent: intent(RECIPIENT, "", "req-1", "1000"), env: feed(env(null), [RECIPIENT]), decision: "DENY", code: "PS_POLICY_003" },
  { name: "a transfer to an unlisted address decides as usual", policy: spendPolicy(null), intent: transfer(RECIPIENT), env: feed(env(null), [POISON]), decision: "ALLOW", code: null },
  { name: "an empty imported list changes nothing", policy: spendPolicy(null), intent: transfer(RECIPIENT), env: feed(env(null), []), decision: "ALLOW", code: null },
];
export const CONTROL_STATE = EMPTY_STATE;
