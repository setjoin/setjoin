// The tray holds only presentation data. File handles and change notes stay
// with the mounted Drive view for as long as an explicit retry is possible.
export interface UploadItem {
	id: string;
	name: string;
	sent: number;
	total: number;
	status: 'uploading' | 'done' | 'error';
	errorMessage?: string;
	location?: { spaceId: number; parentId: number | null };
	retryable?: boolean;
	receipt?: string;
}
