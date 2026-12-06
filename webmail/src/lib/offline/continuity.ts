import { continuityGet, continuityPresent } from "$lib/jmap/client";
import { hasCapability } from "$lib/native";

const TOKEN_PREFIX = "continuity-token:";

/** Present the last external witness before replacing it with the newest token. */
export async function observeContinuity(accountId: string, cancellation?: { signal: AbortSignal; assertActive(): void }): Promise<string> {
  const native =
    typeof window === "undefined" ? undefined : window.setjoinNative;
  if (!native || !hasCapability("recoveryBlob")) return "unavailable";
  const key = TOKEN_PREFIX + accountId;
  const prior = await native.secureStore.get(key);
  cancellation?.assertActive();
  let signal = "none";
  if (prior) {
    const result = cancellation ? await continuityPresent(prior, accountId, cancellation.signal) : await continuityPresent(prior, accountId);
    cancellation?.assertActive();
    signal = result.signalClass;
  }
  const newest = cancellation ? await continuityGet(accountId, cancellation.signal) : await continuityGet(accountId);
  cancellation?.assertActive();
  await native.secureStore.set(key, newest.token);
  return signal;
}
