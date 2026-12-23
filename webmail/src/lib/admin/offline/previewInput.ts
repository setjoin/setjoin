const MAX_POSITIVE_BIGINT_ID = "9223372036854775807";

const PREVIEW_REFUSAL_TYPE =
  "https://setjoin.com/problems/reducer/bz002";
const PREVIEW_REFUSAL_INSTANCE = "/admin/offline/policy-preview";
const PREVIEW_REFUSAL_REMEDIATION =
  "Complete the required authorization, approval, or recovery step before retrying.";

const PREVIEW_REFUSAL_KEYS = [
  "type",
  "title",
  "status",
  "detail",
  "instance",
  "code",
  "retryable",
  "remediation",
];

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function previewIdentifier(text: unknown): string | null {
  if (typeof text !== "string" || !/^[1-9][0-9]{0,18}$/.test(text)) {
    return null;
  }
  if (
    text.length === MAX_POSITIVE_BIGINT_ID.length &&
    text > MAX_POSITIVE_BIGINT_ID
  ) {
    return null;
  }
  return text;
}

export function isPreviewRefusal(value: unknown): boolean {
  if (!isRecord(value)) {
    return false;
  }
  const keys = Object.keys(value);
  if (
    keys.length !== PREVIEW_REFUSAL_KEYS.length ||
    !PREVIEW_REFUSAL_KEYS.every((key) =>
      Object.prototype.hasOwnProperty.call(value, key)
    )
  ) {
    return false;
  }
  return (
    value.type === PREVIEW_REFUSAL_TYPE &&
    value.title === "Forbidden" &&
    value.status === 403 &&
    value.detail === "access denied" &&
    value.instance === PREVIEW_REFUSAL_INSTANCE &&
    value.code === "BZ002" &&
    value.retryable === false &&
    value.remediation === PREVIEW_REFUSAL_REMEDIATION
  );
}
