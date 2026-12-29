export function splitRawMessage(text: string) {
	const boundary = /(?:^|\r?\n)\r?\n/.exec(text);
	if (!boundary) return { headers: text, body: '' };
	return {
		headers: text.slice(0, boundary.index),
		body: text.slice(boundary.index + boundary[0].length),
	};
}
