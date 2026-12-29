/** Triggers a browser download of `blob` named `filename` via a temporary anchor. */
export function downloadBlob(blob: Blob, filename: string): void {
	const a = document.createElement('a');
	const url = URL.createObjectURL(blob);
	try {
		a.href = url;
		a.download = filename;
		document.body.appendChild(a);
		a.click();
	} finally {
		a.remove();
		URL.revokeObjectURL(url);
	}
}
