export interface PolicyDraft {
  name: string;
  scope: "global" | "user" | "group";
  scopeId: string;
  days: string;
  priority: string;
}

type PolicyDraftResult =
  | { ok: true; name: string; scope_id: number | null; max_offline_days: number; priority: number }
  | { ok: false; field: "name" | "scopeId" | "days" | "priority" };

function parseCanonicalInteger(text: string, min: number, max: number): number | null {
  if (!/^(0|[1-9][0-9]*)$/.test(text)) return null;
  const value = Number(text);
  return Number.isSafeInteger(value) && value >= min && value <= max ? value : null;
}

export function validatePolicyDraft(value: PolicyDraft): PolicyDraftResult {
  if (value.name.trim().length === 0) return { ok: false, field: "name" };

  let scopeId: number | null = null;
  if (value.scope !== "global") {
    const parsed = parseCanonicalInteger(value.scopeId, 1, Number.MAX_SAFE_INTEGER);
    if (parsed === null) return { ok: false, field: "scopeId" };
    scopeId = parsed;
  }

  const days = parseCanonicalInteger(value.days, 0, 365);
  if (days === null) return { ok: false, field: "days" };

  const priority = parseCanonicalInteger(value.priority, 0, 9999);
  if (priority === null) return { ok: false, field: "priority" };

  return {
    ok: true,
    name: value.name,
    scope_id: scopeId,
    max_offline_days: days,
    priority,
  };
}
