/** One check a verifier performs. `enforced: false` marks a check a broken mode switched off. */
export interface CheckRow {
  readonly key: string;
  readonly ok: boolean;
  readonly enforced: boolean;
  readonly text: string;
}

export interface Verdict {
  /** True only when every enforced check passed. */
  readonly ok: boolean;
  readonly checks: readonly CheckRow[];
  /** The first enforced check that failed, in words; empty when ok. */
  readonly reason: string;
}

export function verdictOf(checks: CheckRow[]): Verdict {
  const failed = checks.find((c) => c.enforced && !c.ok);
  return { ok: !failed, checks, reason: failed ? failed.text : '' };
}

export const check = (key: string, ok: boolean, text: string, enforced = true): CheckRow => ({ key, ok, enforced, text });
