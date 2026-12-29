import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createReceiptTracker } from './tracker.svelte';
import { controlReceipt, readReceipt } from './receiptApi';
import type { LatestReceipt } from './latestReceipt';

vi.mock('./receiptApi', () => ({
  controlReceipt: vi.fn(), postNewJob: vi.fn(), readReceipt: vi.fn(), uploadFiles: vi.fn(),
}));

type Tracker = ReturnType<typeof createReceiptTracker>;
type Job = Exclude<LatestReceipt, { status: 'none' }>;
const read = vi.mocked(readReceipt);
const control = vi.mocked(controlReceipt);
const job = (status: Job['status'], id = '7'): Job => ({
  projection: 'latest', status, id, sources: ['imap'], progress: {},
});
function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((res) => { resolve = res; });
  return { promise, resolve };
}
const httpError = (status: number) => Object.assign(new Error('raw failure'), { status });
async function flush() { for (let i = 0; i < 12; i += 1) await Promise.resolve(); }
const tick = async () => { await vi.advanceTimersByTimeAsync(2000); await flush(); };
let trackers: Tracker[] = [];
function makeTracker() {
  const tracker = createReceiptTracker({ onDenied: vi.fn(), onClearInputs: vi.fn() });
  trackers.push(tracker); return tracker;
}
async function attachWith(tracker: Tracker, receipt: LatestReceipt) {
  read.mockResolvedValueOnce(receipt); tracker.attach(); await flush();
}
beforeEach(() => {
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
  read.mockReset(); control.mockReset();
});
afterEach(() => {
  for (const tracker of trackers) tracker.detach();
  trackers = []; vi.clearAllMocks(); vi.useRealTimers();
});

describe('receipt tracker polling', () => {
  it('does not overlap a slow pending poll with later ticks', async () => {
    const tracker = makeTracker();
    await attachWith(tracker, job('pending'));
    const slow = deferred<LatestReceipt>(); const next = deferred<LatestReceipt>();
    read.mockReturnValueOnce(slow.promise).mockReturnValueOnce(next.promise);
    await tick();
    expect(read).toHaveBeenCalledTimes(2); expect(tracker.busy).toBe(true); expect(vi.getTimerCount()).toBe(0);
    await vi.advanceTimersByTimeAsync(4000); await flush();
    expect(read).toHaveBeenCalledTimes(2); expect(tracker.busy).toBe(true);
    slow.resolve(job('pending')); await flush();
    expect(tracker.busy).toBe(false); expect(vi.getTimerCount()).toBe(1);
    await tick();
    expect(read).toHaveBeenCalledTimes(3); expect(tracker.busy).toBe(true);
  });
  it('stops polling on a terminal receipt', async () => {
    const tracker = makeTracker();
    await attachWith(tracker, job('pending'));
    read.mockResolvedValueOnce(job('completed'));
    await tick();
    expect(tracker.job?.status).toBe('completed'); expect(vi.getTimerCount()).toBe(0);
    await tick();
    expect(read).toHaveBeenCalledTimes(2);
  });
  it.each(['completed', 'failed', 'cancelled'] as const)('rejects a paused refresh of a %s job', async status => {
    const tracker = makeTracker();
    const terminal = job(status);
    await attachWith(tracker, terminal);
    read.mockResolvedValue(job('paused'));
    await tracker.check();
    expect(tracker.step).toBe('blocked');
    expect(tracker.stale).toBe(true);
    expect(tracker.job).toEqual(terminal);
    expect(vi.getTimerCount()).toBe(0);
    await tracker.control('resume');
    expect(control).not.toHaveBeenCalled();
    expect(read).toHaveBeenCalledTimes(2);
    read.mockResolvedValueOnce(terminal);
    await tracker.check();
    expect(tracker.step).toBe('job');
    expect(tracker.stale).toBe(false);
    expect(tracker.job).toEqual(terminal);
  });
  it('does not fall back to legacy resume when a poll loses the job review', async () => {
    const tracker = makeTracker();
    const paused: Job = { ...job('paused'), sources: ['ews'] };
    const checkpoint = { watermark: 9, resumable: false, finished: false, errors: 0, skipped: 0 };
    const reviewed = { ...paused, progress: { review: { checkpoint } } };
    await attachWith(tracker, reviewed);
    read.mockResolvedValue(paused);
    await tick();
    expect(tracker.step).toBe('blocked');
    expect(tracker.stale).toBe(true);
    expect(tracker.job).toEqual(reviewed);
    await tracker.check();
    await tracker.control('resume');
    expect(control).not.toHaveBeenCalled();
    expect(read).toHaveBeenCalledTimes(3);

    const ready = { ...paused, progress: { review: { checkpoint: { ...checkpoint, resumable: true } } } };
    read.mockResolvedValueOnce(ready).mockResolvedValueOnce(ready)
      .mockResolvedValueOnce({ ...ready, status: 'importing' });
    await tracker.check();
    await tracker.control('resume');
    expect(control).toHaveBeenCalledTimes(1);
    expect(tracker.job?.status).toBe('importing');
  });
  it('remembers a terminal receipt seen while checking whether a pause is still legal', async () => {
    const tracker = makeTracker();
    await attachWith(tracker, job('fetching'));
    read.mockResolvedValueOnce(job('completed')).mockResolvedValue(job('paused'));
    await tracker.control('pause');
    expect(tracker.step).toBe('blocked');
    await tracker.check();
    expect(tracker.step).toBe('blocked');
    expect(tracker.stale).toBe(true);
    expect(vi.getTimerCount()).toBe(0);
    await tracker.control('resume');
    expect(control).not.toHaveBeenCalled();
    read.mockResolvedValueOnce(job('completed'));
    await tracker.check();
    expect(tracker.step).toBe('job');
    expect(tracker.job?.status).toBe('completed');
    expect(tracker.stale).toBe(false);
  });
  it('keeps the last receipt locked until a manual check confirms a missing job', async () => {
    const tracker = makeTracker();
    const previous = job('fetching');
    await attachWith(tracker, previous);
    read.mockResolvedValue({ projection: 'latest', status: 'none' });
    await tick();
    expect(tracker.step).toBe('blocked');
    expect(tracker.stale).toBe(true);
    expect(tracker.job).toEqual(previous);
    expect(vi.getTimerCount()).toBe(0);
    await tracker.control('pause');
    expect(control).not.toHaveBeenCalled();
    expect(read).toHaveBeenCalledTimes(2);
    await tracker.check();
    expect(tracker.step).toBe('setup');
    expect(tracker.job).toBeNull();
  });
  it('stops polling when a poll errors', async () => {
    const tracker = makeTracker();
    await attachWith(tracker, job('pending'));
    read.mockRejectedValueOnce(httpError(503));
    await tick();
    expect(tracker.step).toBe('blocked'); expect(tracker.stale).toBe(true);
    expect(tracker.notice).not.toContain('raw failure'); expect(vi.getTimerCount()).toBe(0);
    await tick();
    expect(read).toHaveBeenCalledTimes(2);
  });
  it('awaits a fresh read before pausing and does not assume the ack applied', async () => {
    const tracker = makeTracker();
    await attachWith(tracker, job('fetching'));
    const before = deferred<LatestReceipt>(); const after = deferred<LatestReceipt>();
    read.mockReturnValueOnce(before.promise).mockReturnValueOnce(after.promise);
    control.mockResolvedValueOnce(undefined);
    const running = tracker.control('pause');
    await flush();
    expect(read).toHaveBeenCalledTimes(2); expect(control).not.toHaveBeenCalled(); expect(tracker.busy).toBe(true);
    before.resolve(job('fetching')); await flush();
    expect(control).toHaveBeenCalledTimes(1); expect(tracker.job?.status).toBe('fetching'); expect(tracker.busy).toBe(true);
    after.resolve(job('paused')); await running;
    expect(tracker.job?.status).toBe('paused'); expect(tracker.busy).toBe(false);
  });
  it('waits for an authoritative read after accepting cancellation', async () => {
    const tracker = makeTracker();
    await attachWith(tracker, job('fetching'));
    const after = deferred<LatestReceipt>();
    read.mockResolvedValueOnce(job('fetching')).mockReturnValueOnce(after.promise);
    control.mockResolvedValueOnce(undefined);
    const running = tracker.control('cancel');
    await flush();
    expect(control).toHaveBeenCalledTimes(1); expect(tracker.job?.status).toBe('fetching'); expect(tracker.busy).toBe(true);
    after.resolve(job('cancelled')); await running;
    expect(tracker.job?.status).toBe('cancelled'); expect(tracker.busy).toBe(false); expect(vi.getTimerCount()).toBe(0);
  });
  it('cannot restore state from a late poll after detach', async () => {
    const tracker = makeTracker();
    await attachWith(tracker, job('pending'));
    const late = deferred<LatestReceipt>();
    read.mockReturnValueOnce(late.promise);
    await tick();
    expect(read).toHaveBeenCalledTimes(2);
    const signal = read.mock.calls[1]?.[0];
    tracker.detach();
    expect(signal?.aborted).toBe(true); expect(tracker.step).toBe('reading'); expect(tracker.job).toBeNull(); expect(tracker.busy).toBe(false);
    late.resolve(job('pending')); await flush();
    expect(tracker.step).toBe('reading'); expect(tracker.job).toBeNull(); expect(tracker.busy).toBe(false); expect(vi.getTimerCount()).toBe(0);
    await vi.advanceTimersByTimeAsync(4000); await flush();
    expect(read).toHaveBeenCalledTimes(2);
  });
});
