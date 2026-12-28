import { resetOverrides, type ItemVersion, type Limits, type QuotaDraft } from './validator';

export interface Preview {
	readonly versions: readonly ItemVersion[];
	readonly defaults: Limits;
	readonly quota: QuotaDraft;
}

const clear = { legalHold: false, litigationHold: false, inPlaceHold: false, worm: false, dpv: false };

export const sample: Preview = {
	versions: [
		{
			revision: 1, parent: null, capturedAt: 1_735_689_600, folder: 'Versions',
			bytes: 8192, protections: clear
		},
		{
			revision: 2, parent: 1, capturedAt: 1_735_776_000, folder: 'Versions',
			bytes: 9216, protections: { ...clear, inPlaceHold: null }
		},
		{
			revision: 3, parent: 2, capturedAt: 1_735_862_400, folder: 'DiscoveryHolds',
			bytes: 10240, protections: { ...clear, litigationHold: true, dpv: true }
		}
	],
	defaults: { IssueWarning: '4096', ProhibitSend: '5120', ProhibitSendReceive: '5632' },
	quota: { used: '4608', overrides: resetOverrides() }
};
