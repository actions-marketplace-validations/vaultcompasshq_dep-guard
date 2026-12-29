// A JSON or YAML file the scan reads may start with a UTF-8 byte order
// mark; npm and pnpm read such a file, so every parser here removes it
// first. One helper, so no parse site is left out.
export function withoutByteOrderMark(content: string): string {
  return content.charCodeAt(0) === 0xfeff ? content.slice(1) : content;
}

// Every C0 and C1 control character (the ESC that starts an ANSI sequence
// included), the Unicode line and paragraph separators (U+2028, U+2029),
// the bidi controls (U+061C, U+202A-202E, U+2066-2069) and the zero-width
// characters (U+200B-200F, U+FEFF). A package name or a config value
// carrying a right-to-left override can make its own tail render reversed
// in a terminal, the trojan-source trick a security tool's own report must
// not become a vector for. This is the set the text report removes, and the
// one a printed path may not carry (quoting.ts). Config validation reads
// REFUSED_CHARS below, which differs from it on purpose.
export const CONTROL_CHARS = new RegExp(
  '[\\u0000-\\u001F\\u007F-\\u009F\\u061C\\u200B-\\u200F\\u2028-\\u202E\\u2066-\\u2069\\uFEFF]',
  'g'
);

// Text from the repository as one safe line: newlines collapse to a space
// first, so "a\nb" reads as "a b" rather than splitting into two lines, and
// every remaining character in CONTROL_CHARS is then removed.
export function sanitizeText(input: string): string {
  return input.replace(/\r\n|\r|\n/g, ' ').replace(CONTROL_CHARS, '');
}

// CONTROL_CHARS without U+061C, U+2028, U+2029 and U+FEFF: what makes a deny
// reason invalid (config.ts). The two sets differ on purpose. Changing this
// one changes which configs load, and so an exit code; changing the one
// above changes only how text prints.
const REFUSED_CHARS = /[\u0000-\u001F\u007F-\u009F\u200B-\u200F\u202A-\u202E\u2066-\u2069]/;

export function hasControlCharacter(input: string): boolean {
  return REFUSED_CHARS.test(input);
}

// Whether sanitizeText would change a string. A fresh pattern each call,
// since the shared one is global and test() on a global pattern keeps state
// between calls.
export function hasStrippedCharacter(input: string): boolean {
  return new RegExp(CONTROL_CHARS.source).test(input);
}
