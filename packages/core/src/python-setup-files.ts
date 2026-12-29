// The project name a setup.cfg or a setup.py declares, read from the text.
//
// Read for one purpose only: a name the repository defines is never sent
// to a public registry (online/local-names.ts), and a Python project can
// declare its name in either file instead of a pyproject.toml. Nothing here
// is judged, and neither file is a dependency manifest to this scanner.
//
// Neither reader runs Python or imports anything. A name that cannot be
// determined from the text alone (an attr: or file: directive, a variable,
// a call, an f-string, ** arguments) is reported as unread with a reason
// and is never guessed: the caller says so in a diagnostic
// (git-source.ts, listLocalNameManifests).
//
// A name that is read is checked and normalised exactly as a pyproject.toml
// project name is (python-manifest.ts): isValidPythonName, then
// normalizePypiName.

import { isValidPythonName, normalizePypiName } from './python-names.js';
import { withoutByteOrderMark } from './text.js';

export type SetupNameResult =
  // The normalised project name.
  | { kind: 'name'; name: string }
  // The file declares no project name.
  | { kind: 'none' }
  // The file declares one, or may, and the text does not say what it is.
  | { kind: 'unread'; reason: string };

const NONE: SetupNameResult = { kind: 'none' };

function unread(reason: string): SetupNameResult {
  return { kind: 'unread', reason };
}

function validName(written: string, invalid: string): SetupNameResult {
  return isValidPythonName(written) ? { kind: 'name', name: normalizePypiName(written) } : unread(invalid);
}

const SECTION_HEADER = /^\[(.+)\]/;
const METADATA_SECTION = 'metadata';
const DEFAULT_SECTION = 'DEFAULT';
const DIRECTIVES = ['attr:', 'file:'];

// Python reads a text file with universal newlines: "\r\n", a lone "\r" and
// "\n" each end a line. Splitting on "\n" alone would read a CR-only file
// as one line and silently miss everything in it.
function universalNewlines(text: string): string {
  return text.replace(/\r\n?/g, '\n');
}

// The characters Python's str.strip() removes and its regex \s matches
// (str.isspace()). Not String.prototype.trim()'s set: Python also strips
// U+001C to U+001F and U+0085, and does not strip U+FEFF. configparser
// strips keys, values and whole lines with it, so a key written
// "name\x1f" is the key "name" there and must be here.
const PYTHON_WHITESPACE = new Set<number>([
  0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x1c, 0x1d, 0x1e, 0x1f, 0x20, 0x85, 0xa0, 0x1680, 0x2000, 0x2001, 0x2002, 0x2003,
  0x2004, 0x2005, 0x2006, 0x2007, 0x2008, 0x2009, 0x200a, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000,
]);

// The index of the first character that is not Python whitespace, or the
// length when there is none.
function pythonIndent(text: string): number {
  let index = 0;
  while (index < text.length && PYTHON_WHITESPACE.has(text.charCodeAt(index))) {
    index += 1;
  }
  return index;
}

function pythonStrip(text: string): string {
  let end = text.length;
  while (end > 0 && PYTHON_WHITESPACE.has(text.charCodeAt(end - 1))) {
    end -= 1;
  }
  return text.slice(pythonIndent(text.slice(0, end)), end);
}

/**
 * The `name` of the `[metadata]` section of a setup.cfg, by the rules of
 * Python's configparser as setuptools uses it: lines end at "\r\n", "\r" or
 * "\n"; `=` or `:` delimits; the key is case-insensitive and the section
 * name is not; whitespace is what Python's str.strip() removes; a line
 * whose first character after any indentation is `#` or `;` is a comment; a
 * comment cannot follow a value on its line; quotes are part of the value;
 * and a more deeply indented line continues the value above it.
 *
 * Unread: an `attr:` or `file:` directive, a continued value, a value that
 * is not a valid project name (a quoted one, one with a trailing comment,
 * `%(...)s` interpolation), two different names, and a `[DEFAULT]` name
 * that a `[metadata]` section with no name of its own would inherit.
 */
export function readSetupCfgName(content: string): SetupNameResult {
  let section: string | null = null;
  // The indentation of the option the current line could continue, or null
  // when no option is open (start of file, or just after a section header).
  let optionIndent: number | null = null;
  let openName: { value: string; continued: boolean } | null = null;
  const names: Array<{ value: string; continued: boolean }> = [];
  let sawMetadata = false;
  let defaultName = false;

  for (const line of universalNewlines(withoutByteOrderMark(content)).split('\n')) {
    const trimmed = pythonStrip(line);
    if (trimmed === '' || trimmed.startsWith('#') || trimmed.startsWith(';')) {
      continue;
    }
    const indent = pythonIndent(line);
    if (optionIndent !== null && indent > optionIndent) {
      if (openName !== null) {
        openName.continued = true;
      }
      continue;
    }
    openName = null;
    const header = SECTION_HEADER.exec(trimmed);
    if (header !== null) {
      section = header[1] ?? null;
      optionIndent = null;
      sawMetadata ||= section === METADATA_SECTION;
      continue;
    }
    optionIndent = indent;
    const delimiter = trimmed.search(/[=:]/);
    if (delimiter === -1) {
      continue;
    }
    const key = pythonStrip(trimmed.slice(0, delimiter)).toLowerCase();
    if (key !== 'name') {
      continue;
    }
    if (section === METADATA_SECTION) {
      openName = { value: pythonStrip(trimmed.slice(delimiter + 1)), continued: false };
      names.push(openName);
    } else if (section === DEFAULT_SECTION) {
      defaultName = true;
    }
  }

  if (names.some((entry) => entry.continued)) {
    return unread('its [metadata] name is continued over several lines');
  }
  const values = [...new Set(names.map((entry) => entry.value).filter((value) => value !== ''))];
  if (values.length > 1) {
    return unread('its [metadata] section declares more than one name');
  }
  const value = values[0];
  if (value === undefined) {
    return defaultName && sawMetadata ? unread('its [metadata] name would come from a [DEFAULT] section') : NONE;
  }
  for (const directive of DIRECTIVES) {
    if (value.toLowerCase().startsWith(directive)) {
      return unread(`its [metadata] name is an "${directive}" directive, which is resolved only when the project is built`);
    }
  }
  return validName(value, 'its [metadata] name is not a plain project name');
}

type PyToken =
  | { type: 'string'; prefix: string; value: string }
  | { type: 'word'; text: string }
  | { type: 'op'; text: string };

const WORD_START = /[A-Za-z_]/;
const WORD_PART = /[A-Za-z0-9_]/;
const STRING_PREFIX = /^[rRbBuUfF]{1,2}$/;
// A real setup.py has a few thousand tokens. Past this the file is not
// read at all: the bound is a backstop on the work one file can cost.
const MAX_PYTHON_TOKENS = 100_000;

// An f-string's replacement fields can hold any expression, and since
// Python 3.12 that includes the quote that opened the string
// (f"{d["k"]}"). This tokenizer ends a string at the first matching quote,
// so such a string would end early and everything after it would be
// misread. The sign of it is a field still open where the token ended.
function fieldsBalance(value: string): boolean {
  let open = 0;
  for (const char of value.replace(/\{\{|\}\}/g, '')) {
    if (char === '{') {
      open += 1;
    } else if (char === '}') {
      open -= 1;
    }
  }
  return open === 0;
}

// Enough of Python's lexical structure to find a call and its keyword
// arguments: comments are dropped, every string literal is one token
// whatever it contains, names are words, and anything else is a
// one-character operator, except `**` and `==`. `source` has "\n" line
// endings only. Returns a reason instead of tokens when the text cannot be
// tokenized with certainty.
function tokenizePython(source: string): PyToken[] | string {
  const tokens: PyToken[] = [];
  let index = 0;
  const readString = (prefix: string): string | null => {
    const quote = source[index] as string;
    const triple = source.startsWith(quote.repeat(3), index);
    const fence = triple ? quote.repeat(3) : quote;
    let cursor = index + fence.length;
    while (cursor < source.length) {
      const char = source[cursor] as string;
      if (char === '\\') {
        cursor += 2;
        continue;
      }
      if (!triple && char === '\n') {
        break;
      }
      if (source.startsWith(fence, cursor)) {
        const value = source.slice(index + fence.length, cursor);
        if (prefix.includes('f') && !fieldsBalance(value)) {
          return 'an f-string in it has a replacement field this reader cannot close';
        }
        tokens.push({ type: 'string', prefix, value });
        index = cursor + fence.length;
        return null;
      }
      cursor += 1;
    }
    return 'a string literal in it never closes';
  };
  while (index < source.length) {
    if (tokens.length > MAX_PYTHON_TOKENS) {
      return 'it is too large to read for a name';
    }
    const char = source[index] as string;
    if (char === '#') {
      const end = source.indexOf('\n', index);
      index = end === -1 ? source.length : end;
      continue;
    }
    if (char === '"' || char === "'") {
      const failure = readString('');
      if (failure !== null) {
        return failure;
      }
      continue;
    }
    if (WORD_START.test(char)) {
      let end = index + 1;
      while (end < source.length && WORD_PART.test(source[end] as string)) {
        end += 1;
      }
      const text = source.slice(index, end);
      const next = source[end];
      index = end;
      if ((next === '"' || next === "'") && STRING_PREFIX.test(text)) {
        const failure = readString(text.toLowerCase());
        if (failure !== null) {
          return failure;
        }
        continue;
      }
      tokens.push({ type: 'word', text });
      continue;
    }
    // Python's own whitespace between tokens, and a line continuation.
    if (char === ' ' || char === '\t' || char === '\n' || char === '\f' || char === '\\') {
      index += 1;
      continue;
    }
    // Python normalises identifiers (NFKC), so a fullwidth "name" or
    // "setup" is the same identifier as the ASCII one, and this reader
    // compares words as written. A control character is no token of
    // Python's at all. Either way the text is not what this reader reads.
    if (char.charCodeAt(0) > 0x7e || char.charCodeAt(0) < 0x20) {
      return 'it has a non-ASCII or control character outside a string or comment';
    }
    const pair = source.slice(index, index + 2);
    if (pair === '**' || pair === '==') {
      tokens.push({ type: 'op', text: pair });
      index += 2;
      continue;
    }
    tokens.push({ type: 'op', text: char });
    index += 1;
  }
  return tokens;
}

function isOp(token: PyToken | undefined, text: string): boolean {
  return token !== undefined && token.type === 'op' && token.text === text;
}

function isWord(token: PyToken | undefined, text: string): boolean {
  return token !== undefined && token.type === 'word' && token.text === text;
}

// Whether the word at `index` followed by "(" is a call of setuptools' (or
// distutils') setup: bare `setup(`, `setuptools.setup(` or `core.setup(`.
// A `def setup(` and a method of any other object are not.
function isSetupCall(tokens: readonly PyToken[], index: number): boolean {
  if (!isWord(tokens[index], 'setup') || !isOp(tokens[index + 1], '(')) {
    return false;
  }
  const before = tokens[index - 1];
  if (isWord(before, 'def') || isWord(before, 'class')) {
    return false;
  }
  if (isOp(before, '.')) {
    return isWord(tokens[index - 2], 'setuptools') || isWord(tokens[index - 2], 'core');
  }
  return true;
}

const OPENERS = new Set(['(', '[', '{']);
const CLOSERS = new Set([')', ']', '}']);

// One open bracket. `call` is set when the bracket opens a setup( call.
interface Frame {
  call: SetupCall | null;
  // True until the first token of the current top-level argument.
  argumentStart: boolean;
  // The name= value being read at this level, if one is.
  value: NameValue | null;
}

// A name= value: how many tokens it has directly at the call's level (a
// nested bracket counts once, for its opener), and the first of them.
interface NameValue {
  count: number;
  first: PyToken | null;
}

interface SetupCall {
  nameValues: NameValue[];
  spread: boolean;
  // A `lambda` directly among the arguments: its parameter list has commas
  // and `name=...` defaults that are not arguments of this call.
  lambda: boolean;
}

/**
 * The string literal a setup.py passes as `name=` to a `setup(` call, read
 * from the text without running it, in one pass over its tokens. A literal
 * is one plain string token, single, double or triple quoted, with an
 * optional `u` or `r` prefix, given as a direct keyword argument of the
 * call.
 *
 * Unread, whenever the text does not settle the name: a `name=` that is
 * anything else (a variable, a call, an f-string, bytes, a concatenation,
 * adjacent literals, a parenthesised literal); a literal that is not a
 * valid project name; a call with `**` arguments and no literal `name=`; a
 * call with a `lambda` directly among its arguments; calls that do not
 * agree on one name; brackets or strings that do not close; an f-string
 * whose replacement field does not close within the token; any non-ASCII
 * character outside a string or comment; and a file of more than
 * MAX_PYTHON_TOKENS tokens. None: no `setup(` call, or none that passes a
 * name.
 */
export function readSetupPyName(content: string): SetupNameResult {
  const tokens = tokenizePython(universalNewlines(withoutByteOrderMark(content)));
  if (typeof tokens === 'string') {
    return unread(tokens);
  }
  const calls: SetupCall[] = [];
  const stack: Frame[] = [];
  for (let index = 0; index < tokens.length; index += 1) {
    const token = tokens[index] as PyToken;
    const frame = stack[stack.length - 1];
    if (token.type === 'op' && CLOSERS.has(token.text)) {
      if (frame === undefined) {
        return unread('its brackets do not balance');
      }
      stack.pop();
      continue;
    }
    // Everything below is a token directly inside `frame`, a nested
    // opening bracket included.
    let consumed = false;
    if (frame !== undefined && frame.call !== null) {
      if (isOp(token, ',')) {
        frame.argumentStart = true;
        frame.value = null;
        consumed = true;
      } else {
        if (isWord(token, 'lambda')) {
          frame.call.lambda = true;
        }
        if (frame.argumentStart && isOp(token, '**')) {
          frame.call.spread = true;
        } else if (frame.argumentStart && isWord(token, 'name') && isOp(tokens[index + 1], '=')) {
          frame.value = { count: 0, first: null };
          frame.call.nameValues.push(frame.value);
          index += 1;
          consumed = true;
        }
        frame.argumentStart = false;
      }
      if (!consumed && frame.value !== null) {
        frame.value.first ??= token;
        frame.value.count += 1;
      }
    }
    if (token.type === 'op' && OPENERS.has(token.text)) {
      const call: SetupCall | null =
        token.text === '(' && isSetupCall(tokens, index - 1) ? { nameValues: [], spread: false, lambda: false } : null;
      if (call !== null) {
        calls.push(call);
      }
      stack.push({ call, argumentStart: true, value: null });
    }
  }
  if (stack.length > 0) {
    return unread(
      stack.some((frame) => frame.call !== null) ? 'a setup( call in it never closes' : 'its brackets do not balance'
    );
  }

  const literals = new Set<string>();
  let nameless = 0;
  let spread = false;
  for (const call of calls) {
    if (call.lambda) {
      return unread('a setup() call in it has a lambda among its arguments, so its keywords cannot be told apart');
    }
    if (call.nameValues.length === 0) {
      nameless += 1;
      spread ||= call.spread;
      continue;
    }
    for (const value of call.nameValues) {
      const only = value.count === 1 ? value.first : null;
      if (only === null || only.type !== 'string' || !['', 'u', 'r'].includes(only.prefix)) {
        return unread('the name= it passes to setup() is not a string literal');
      }
      if (!isValidPythonName(only.value)) {
        return unread('the name= it passes to setup() is not a plain project name');
      }
      literals.add(normalizePypiName(only.value));
    }
  }
  if (literals.size > 1 || (literals.size === 1 && nameless > 0)) {
    return unread('its setup() calls do not agree on one name');
  }
  const [name] = literals;
  if (name !== undefined) {
    return { kind: 'name', name };
  }
  return spread ? unread('it calls setup() with ** arguments and no literal name=') : NONE;
}
