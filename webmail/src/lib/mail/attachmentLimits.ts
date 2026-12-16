/** Client-side attachment cap — mirrors the send reducer's 25 MiB server cap. */
export const MAX_ATTACH_BYTES = 26214400;

/** WAVE-5 #2: mime whitelist for an inline body image (paste/drag/toolbar-upload).
 *  SVG is deliberately excluded — it is script-bearing and the compose preview
 *  is NOT sandboxed, so a pasted/dropped SVG falls through to the ordinary
 *  file-attachment path instead of being inlined into the body. */
export const INLINE_IMAGE_TYPES = ['image/png', 'image/jpeg', 'image/gif', 'image/webp'];
