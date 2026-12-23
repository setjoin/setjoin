export interface MAMPolicyItem {
  id: number;
  policy_key: string;
  policy_value: string;
  updated_at: string;
}

export interface MAMGroupPolicyItem extends MAMPolicyItem {
  group_type: string;
  group_id: number;
}

export interface MAMPolicyListResponse {
  global: MAMPolicyItem[];
  groups: MAMGroupPolicyItem[];
}

function invalidResponse(): Error {
  return new Error("Invalid MAM policy list response");
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

function hasOwn(record: Record<string, unknown>, key: string): boolean {
  return Object.prototype.hasOwnProperty.call(record, key);
}

function isSafeInteger(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value);
}

function isSafeId(value: unknown): value is number {
  return isSafeInteger(value) && value > 0;
}

function isPolicyItem(value: unknown): value is MAMPolicyItem {
  if (!isPlainObject(value)) {
    return false;
  }
  return (
    hasOwn(value, "id") &&
    isSafeId(value.id) &&
    hasOwn(value, "policy_key") &&
    typeof value.policy_key === "string" &&
    hasOwn(value, "policy_value") &&
    typeof value.policy_value === "string" &&
    hasOwn(value, "updated_at") &&
    typeof value.updated_at === "string"
  );
}

function isGroupPolicyItem(value: unknown): value is MAMGroupPolicyItem {
  if (!isPlainObject(value) || !isPolicyItem(value)) {
    return false;
  }
  return (
    hasOwn(value, "group_type") &&
    typeof value.group_type === "string" &&
    hasOwn(value, "group_id") &&
    // group_id is a bigint reference: the service accepts 0 and negative IDs.
    // Row primary keys (id) remain positive safe integers.
    isSafeInteger(value.group_id)
  );
}

function normalizeLayer(value: unknown): unknown[] {
  if (value === null) {
    return [];
  }
  if (!Array.isArray(value)) {
    throw invalidResponse();
  }
  return value;
}

export function decodeMAMPolicyListResponse(
  value: unknown,
): MAMPolicyListResponse {
  if (!isPlainObject(value)) {
    throw invalidResponse();
  }
  if (!hasOwn(value, "global") || !hasOwn(value, "groups")) {
    throw invalidResponse();
  }

  const globalRows = normalizeLayer(value.global);
  const groupRows = normalizeLayer(value.groups);

  const global: MAMPolicyItem[] = [];
  const globalKeys = new Set<string>();
  for (const row of globalRows) {
    if (!isPolicyItem(row)) {
      throw invalidResponse();
    }
    if (globalKeys.has(row.policy_key)) {
      throw invalidResponse();
    }
    globalKeys.add(row.policy_key);
    global.push(row);
  }

  const groups: MAMGroupPolicyItem[] = [];
  const groupKeys = new Set<string>();
  for (const row of groupRows) {
    if (!isGroupPolicyItem(row)) {
      throw invalidResponse();
    }
    const scope = JSON.stringify([row.group_type, row.group_id, row.policy_key]);
    if (groupKeys.has(scope)) throw invalidResponse();
    groupKeys.add(scope);
    groups.push(row);
  }

  return { global, groups };
}
