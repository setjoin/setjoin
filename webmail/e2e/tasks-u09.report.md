# Tasks accessibility verification for #988

The synthetic U09 cases target the personal Tasks list with a middle row, a due date and a reminder. The privacy cases use a separate synthetic member and local fixtures. The candidate uses native controls and ARIA. No speech API, external speech provider or separate reading switch is involved.

## Baseline and automated coverage

The supplied checkout matched origin/main at 6a9191e50. In the unmodified UI, Escape returned to the originating Edit control. A partial date could submit, completing the filtered middle row missed its successor, and the locked document retained the task dialog. The browser fixture intercepts all API requests and rejects external origins.

Local Windows verification used Node 26.8.1, Playwright 1.62.1 and headless Chromium 151.0.7922.34. The uncommitted candidate passed 479 targeted Vitest tests in 25 files, Svelte check with zero errors and warnings, ESLint, Stylelint and the Vite production build. Eight loopback browser cases passed with synthetic member data, including the U09 forced-colors circuit at 740 × 900 and the seven existing Tasks checks from #901 in English, Chinese and German. The U09 test observed the checkbox blur destination directly. T3 received focus without an intermediate blank target.

The privacy tests drive the existing vault lock state and simulate native unlock outcomes. Tasks observes that state even when connectivity changes. The tests do not exercise a hardware vault, an idle timeout or the operating system speech queue. A lock discards unsaved task and list drafts, filters, status feedback and cached rows. The verified personal view retains its list or board display mode.

| Case | Reproducible check | Expected result |
| --- | --- | --- |
| U09-01 | `tasks-u09.spec.ts` runs in Chromium against the static SPA with a narrow viewport and forced colors. Tab from the list through T1 and T2, press Enter on Edit, then Escape. | The original T2 Edit control has a visible outline. Title, checkbox label and edit targets meet the touch floor. |
| U09-02 | Remove one native date segment, attempt Save, correct it, save and activate the checkbox separately. `TasksApp.u09.test.ts` also counts live DOM updates and covers errors and Undo. | An invalid field has a description and focus. Saving the date retains the prior status. One completion update survives repeated reads. Focus moves to T3 or the visible filter. Ordinary Undo restores the previous status. Recurring tasks retain Reopen because a new occurrence may already exist. |
| U09-03 | `TasksApp.privacy.test.ts` exercises lock with real Tasks stores and synthetic JMAP responses. Inspect the document, controls, toasts and delayed results during lock and retry. | No task content in the locked document. Closed drafts stay closed. Only a verified fresh personal board resumes, with focus on the filter and no live title replay. |

## U09-04 Windows coverage gaps

| Environment | Actions and information still to verify | Result |
| --- | --- | --- |
| Windows Narrator with Edge | Tab order and visible focus, title, state, due time, reminder, announced invalid field, Escape, completion count, T3, Undo and assertive failure | Pending authorized device run |
| Windows NVDA with Firefox and Chrome | Repeat in browse and forms modes. Check reminder and error separately, inline correction, completion count and focus return | Pending authorized device run |
| Both readers with the enrolled native Windows client | Lock with title focused and speech pending, Tab while locked, reject a failed unlock, then verify access and focus after unlock. Listen for retained or repeated speech | Pending authorized device run |
| Outlook Classic on Windows with each reader | Repeat the same synthetic steps on independent copies and compare information and focus for each case | Pending authorized reference installation |

Record Windows, client, browser, reader and Outlook builds, locale, region, member role, settings and sample identifier for each isolated run. Keep redacted expected and observed results, differences and reviewer decisions. Leave unexplained differences open. DOM mutation counts cannot establish speech counts or clear an assistive technology's own speech buffer. Any decision on standalone reading remains pending.
