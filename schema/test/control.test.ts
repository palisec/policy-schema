import { describe, expect, it } from "vitest";
import { classifyPolicyChange, evaluate, validatePolicy, type Policy } from "../src";
import { CONTROL_CASES, CONTROL_STATE } from "./control-cases";
import { spendPolicy } from "./spend-cases";

const RESOLVER_A = "0x7b9F2Ef16eAEa276eE9f2884A22A1b33A470c959";
const GENESIS = "0xB3D33Af2cE8cE0792942B487E2213ac665DD83E2";

describe("account configuration, control binding and imported deny lists (schema 1.7)", () => {
  for (const c of CONTROL_CASES)
    it(c.name, () => {
      expect(validatePolicy(c.policy)).toEqual([]);
      const r = evaluate(c.policy, c.intent, CONTROL_STATE, c.env);
      expect({ d: r.decision, c: r.reason_code }, r.message).toEqual({ d: c.decision, c: c.code });
    });

  it("rejects schema 1.7 fields on older versions and malformed values", () => {
    const p = { ...spendPolicy(null), account_config: { allow: ["modules"] } } as Policy;
    expect(validatePolicy(p).map((e) => e.path)).toContain("$.account_config");
    const q = { ...spendPolicy(null), schema_version: "1.7", account_config: { allow: ["modules", "modules"] } } as Policy;
    expect(validatePolicy(q).map((e) => e.path)).toContain("$.account_config.allow");
    const r = { ...spendPolicy(null), schema_version: "1.7", control_binding: { resolver: "0x1", token: "0x2", token_id: "x", fingerprint: "0xAB" } } as unknown as Policy;
    expect(validatePolicy(r).map((e) => e.path)).toEqual(
      expect.arrayContaining(["$.control_binding.resolver", "$.control_binding.token", "$.control_binding.token_id", "$.control_binding.fingerprint"]),
    );
  });

  it("classifies the new fields: allowing a change or a new fingerprint loosens, binding tightens", () => {
    const base = { ...spendPolicy(null), schema_version: "1.7" } as Policy;
    const allow = { ...base, account_config: { allow: ["modules"] } } as Policy;
    expect(classifyPolicyChange(base, allow).loosening).toBe(true);
    expect(classifyPolicyChange(allow, base).loosening).toBe(false);
    const cb = { resolver: RESOLVER_A, token: GENESIS, token_id: "1", fingerprint: "0x" + "ab".repeat(32) } as Policy["control_binding"];
    const bound = { ...base, control_binding: cb } as Policy;
    expect(classifyPolicyChange(base, bound).loosening).toBe(false);
    expect(classifyPolicyChange(bound, base).loosening).toBe(true);
    const rebound = { ...base, control_binding: { ...cb!, fingerprint: "0x" + "cd".repeat(32) } } as Policy;
    expect(classifyPolicyChange(bound, rebound).loosening).toBe(true);
  });
});
