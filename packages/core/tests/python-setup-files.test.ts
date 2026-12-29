// The project name a setup.cfg or a setup.py declares, read statically.
//
// These two readers exist for one purpose: keeping a name the repository
// defines off pypi.org (online/local-names.ts). Neither runs Python. A name
// that cannot be determined from the text is reported as unread with a
// reason, never guessed.
import { readSetupCfgName, readSetupPyName } from '../src/python-setup-files.js';

describe('setup.cfg: [metadata] name', () => {
  test('a plain name is read and normalised the way a pyproject.toml project name is', () => {
    expect(readSetupCfgName('[metadata]\nname = Acme_Internal.Auth\n')).toEqual({
      kind: 'name',
      name: 'acme-internal-auth',
    });
  });

  test('runs of separators collapse to one hyphen', () => {
    expect(readSetupCfgName('[metadata]\nname = acme__internal-.auth\n')).toEqual({
      kind: 'name',
      name: 'acme-internal-auth',
    });
  });

  test('whitespace around the key, the delimiter and the value is not part of the name', () => {
    expect(readSetupCfgName('[metadata]\n  name   =   acme-auth   \n')).toEqual({ kind: 'name', name: 'acme-auth' });
    expect(readSetupCfgName('[metadata]\nname=acme-auth\n')).toEqual({ kind: 'name', name: 'acme-auth' });
  });

  test('a colon delimits as well as an equals sign, and the key is case-insensitive', () => {
    expect(readSetupCfgName('[metadata]\nName: acme-auth\n')).toEqual({ kind: 'name', name: 'acme-auth' });
  });

  test('CRLF line endings and a byte order mark are tolerated', () => {
    expect(readSetupCfgName(String.fromCharCode(0xfeff) + '[metadata]\r\nname = acme-auth\r\nversion = 1.0\r\n')).toEqual({
      kind: 'name',
      name: 'acme-auth',
    });
  });

  test('full-line comments are skipped, both # and ;', () => {
    const text = ['# a comment', '[metadata]', '; name = wrong-one', '# name = wrong-two', 'name = acme-auth', ''].join('\n');
    expect(readSetupCfgName(text)).toEqual({ kind: 'name', name: 'acme-auth' });
  });

  test('a name under another section does not count', () => {
    const text = ['[options]', 'name = not-this', '[tool:pytest]', 'name = nor-this', '[metadata.extra]', 'name = nor-that', ''].join('\n');
    expect(readSetupCfgName(text)).toEqual({ kind: 'none' });
  });

  test('a name after [metadata] ends is not read as the metadata name', () => {
    const text = ['[metadata]', 'version = 1.0', '[options]', 'name = not-this', ''].join('\n');
    expect(readSetupCfgName(text)).toEqual({ kind: 'none' });
  });

  test('the section name is case-sensitive, as configparser has it', () => {
    expect(readSetupCfgName('[Metadata]\nname = acme-auth\n')).toEqual({ kind: 'none' });
  });

  test('a file with no [metadata] name declares none', () => {
    expect(readSetupCfgName('[flake8]\nmax-line-length = 100\n')).toEqual({ kind: 'none' });
    expect(readSetupCfgName('')).toEqual({ kind: 'none' });
    expect(readSetupCfgName('[metadata]\nversion = 1.0\n')).toEqual({ kind: 'none' });
  });

  test('an empty name declares none', () => {
    expect(readSetupCfgName('[metadata]\nname =\nversion = 1.0\n')).toEqual({ kind: 'none' });
  });

  test('quotes are part of an ini value, so a quoted name is not a name: unread, not guessed', () => {
    expect(readSetupCfgName('[metadata]\nname = "acme-auth"\n').kind).toBe('unread');
    expect(readSetupCfgName("[metadata]\nname = 'acme-auth'\n").kind).toBe('unread');
  });

  test('an inline comment is part of the value in configparser, so the name is unread', () => {
    expect(readSetupCfgName('[metadata]\nname = acme-auth  # the package\n').kind).toBe('unread');
  });

  test('attr: and file: directives cannot be resolved statically', () => {
    const attr = readSetupCfgName('[metadata]\nname = attr: acme.__name__\n');
    expect(attr.kind).toBe('unread');
    expect(attr.kind === 'unread' ? attr.reason : '').toContain('attr:');
    const file = readSetupCfgName('[metadata]\nname = file: NAME.txt\n');
    expect(file.kind).toBe('unread');
    expect(file.kind === 'unread' ? file.reason : '').toContain('file:');
  });

  test('a value continued on an indented line is unread', () => {
    expect(readSetupCfgName('[metadata]\nname = acme\n    auth\n').kind).toBe('unread');
    expect(readSetupCfgName('[metadata]\nname =\n    acme-auth\n').kind).toBe('unread');
  });

  test('an indented comment or a blank line after the name is not a continuation', () => {
    expect(readSetupCfgName('[metadata]\nname = acme-auth\n    # indented comment\n\nversion = 1\n')).toEqual({
      kind: 'name',
      name: 'acme-auth',
    });
  });

  test('two different [metadata] names are unread; the same name twice is that name', () => {
    expect(readSetupCfgName('[metadata]\nname = one\nname = two\n').kind).toBe('unread');
    expect(readSetupCfgName('[metadata]\nname = one\n[options]\n[metadata]\nname = one\n')).toEqual({
      kind: 'name',
      name: 'one',
    });
  });

  test('a [DEFAULT] name with a [metadata] section that sets none is unread', () => {
    expect(readSetupCfgName('[DEFAULT]\nname = inherited\n[metadata]\nversion = 1\n').kind).toBe('unread');
    // With no [metadata] section at all the default reaches no metadata.
    expect(readSetupCfgName('[DEFAULT]\nname = inherited\n[flake8]\nx = 1\n')).toEqual({ kind: 'none' });
  });

  test('interpolation syntax is not a name', () => {
    expect(readSetupCfgName('[metadata]\nname = %(project)s\n').kind).toBe('unread');
  });
});

describe('setup.py: a string literal passed as name= to setup(', () => {
  test('double and single quotes', () => {
    expect(readSetupPyName('from setuptools import setup\nsetup(name="Acme_Auth", version="1.0")\n')).toEqual({
      kind: 'name',
      name: 'acme-auth',
    });
    expect(readSetupPyName("from setuptools import setup\nsetup(name='acme.auth')\n")).toEqual({
      kind: 'name',
      name: 'acme-auth',
    });
  });

  test('spread over lines, with whitespace around the equals sign and a trailing comma', () => {
    const text = ['import setuptools', '', 'setuptools.setup(', '    version="1.0",', '    name = "acme-auth",', ')', ''].join('\n');
    expect(readSetupPyName(text)).toEqual({ kind: 'name', name: 'acme-auth' });
  });

  test('distutils.core.setup counts too', () => {
    expect(readSetupPyName('import distutils.core\ndistutils.core.setup(name="acme-auth")\n')).toEqual({
      kind: 'name',
      name: 'acme-auth',
    });
  });

  test('u and r prefixes and triple quotes are still literals', () => {
    expect(readSetupPyName('setup(name=u"acme-auth")\n')).toEqual({ kind: 'name', name: 'acme-auth' });
    expect(readSetupPyName("setup(name=r'acme-auth')\n")).toEqual({ kind: 'name', name: 'acme-auth' });
    expect(readSetupPyName('setup(name="""acme-auth""")\n')).toEqual({ kind: 'name', name: 'acme-auth' });
  });

  test('a name= in a comment or inside another string is not read', () => {
    const text = [
      '# setup(name="commented-out")',
      'DOC = """',
      'setup(name="in-a-docstring")',
      '"""',
      'setup(',
      '    # name="commented-arg",',
      '    description="call setup(name=\'in-a-string\') to install",',
      '    name="acme-auth",',
      ')',
      '',
    ].join('\n');
    expect(readSetupPyName(text)).toEqual({ kind: 'name', name: 'acme-auth' });
  });

  test('a name= of a nested call is not the project name', () => {
    const text = 'setup(ext_modules=[Extension(name="acme._speedups", sources=["x.c"])], name="acme-auth")\n';
    expect(readSetupPyName(text)).toEqual({ kind: 'name', name: 'acme-auth' });
  });

  test('other keywords that end in name are not name', () => {
    expect(readSetupPyName('setup(author_name="someone", fullname="x")\n')).toEqual({ kind: 'none' });
  });

  test('a variable, a call, an f-string, bytes, a concatenation or adjacent literals are unread', () => {
    for (const value of [
      'NAME',
      'get_name()',
      'f"acme-{suffix}"',
      'b"acme-auth"',
      '"acme-" + SUFFIX',
      '"acme-" "auth"',
      '("acme-auth")',
      'about["name"]',
      '"acme-%s" % flavour',
    ]) {
      const result = readSetupPyName(`setup(name=${value}, version="1.0")\n`);
      expect([value, result.kind]).toEqual([value, 'unread']);
    }
  });

  test('a literal that is not a valid project name is unread', () => {
    expect(readSetupPyName('setup(name="acme auth")\n').kind).toBe('unread');
    expect(readSetupPyName('setup(name="")\n').kind).toBe('unread');
    expect(readSetupPyName('setup(name="acme\\x2dauth")\n').kind).toBe('unread');
  });

  test('setup() with no name= declares none, as does a file with no setup( call', () => {
    expect(readSetupPyName('from setuptools import setup\nsetup()\n')).toEqual({ kind: 'none' });
    expect(readSetupPyName('from setuptools import setup\nsetup(version="1.0")\n')).toEqual({ kind: 'none' });
    expect(readSetupPyName('print("hello")\n')).toEqual({ kind: 'none' });
  });

  test('setup(**kwargs) may carry a name this reader cannot see: unread', () => {
    expect(readSetupPyName('setup(**metadata)\n').kind).toBe('unread');
    expect(readSetupPyName('setup(version="1", **metadata)\n').kind).toBe('unread');
    // A literal name= beside it is the name: Python refuses a duplicate keyword.
    expect(readSetupPyName('setup(name="acme-auth", **metadata)\n')).toEqual({ kind: 'name', name: 'acme-auth' });
  });

  test('a def setup( and a method of another object are not the setuptools call', () => {
    const text = ['def setup(app):', '    app.setup(name="not-this")', 'logging.setup(name="nor-this")', ''].join('\n');
    expect(readSetupPyName(text)).toEqual({ kind: 'none' });
  });

  test('two calls with different names are unread; the same literal in both is that name', () => {
    const differing = ['if LEGACY:', '    setup(name="acme-legacy")', 'else:', '    setup(name="acme-auth")', ''].join('\n');
    expect(readSetupPyName(differing).kind).toBe('unread');
    const same = ['if LEGACY:', '    setup(name="acme-auth", zip_safe=False)', 'else:', '    setup(name="acme-auth")', ''].join('\n');
    expect(readSetupPyName(same)).toEqual({ kind: 'name', name: 'acme-auth' });
  });

  test('one call with a literal and another with a dynamic name is unread', () => {
    expect(readSetupPyName('setup(name="acme-auth")\nsetup(name=OTHER)\n').kind).toBe('unread');
  });

  test('an unterminated call or string is unread rather than half-read', () => {
    expect(readSetupPyName('setup(name="acme-auth"\n').kind).toBe('unread');
    expect(readSetupPyName('setup(name="acme-auth\n').kind).toBe('unread');
  });
});

// Review round: wherever the reader is not certain, the answer is unread,
// never a silent none and never a guessed name.
describe('setup.cfg: line endings and whitespace are Python\'s, not JavaScript\'s', () => {
  test('CR-only line endings are line endings, as Python reads the file', () => {
    expect(readSetupCfgName('[metadata]\rname = secret-cr\r')).toEqual({ kind: 'name', name: 'secret-cr' });
    expect(readSetupCfgName('[options]\rname = other\r[metadata]\rversion = 1\rname = secret-cr\r')).toEqual({
      kind: 'name',
      name: 'secret-cr',
    });
  });

  // str.strip() removes these; String.prototype.trim() does not.
  const PYTHON_ONLY = [0x1c, 0x1d, 0x1e, 0x1f, 0x85];

  test.each(PYTHON_ONLY)('U+%s is stripped around the key, the value and the section header', (code) => {
    const ws = String.fromCharCode(code);
    const expected = { kind: 'name', name: 'secret' };
    expect(readSetupCfgName(`[metadata]\nname${ws}= secret\n`)).toEqual(expected);
    expect(readSetupCfgName(`[metadata]\n${ws}name = secret\n`)).toEqual(expected);
    expect(readSetupCfgName(`[metadata]\nname =${ws}secret${ws}\n`)).toEqual(expected);
    expect(readSetupCfgName(`${ws}[metadata]${ws}\nname = secret\n`)).toEqual(expected);
    // Indentation made of it continues a value, as any other whitespace does.
    expect(readSetupCfgName(`[metadata]\nname = secret\n${ws}${ws}more\n`).kind).toBe('unread');
    // A line of nothing else is blank.
    expect(readSetupCfgName(`[metadata]\n${ws}\nname = secret\n`)).toEqual(expected);
  });

  test('a byte order mark inside the file is not whitespace to Python, so the key is not name', () => {
    const bom = String.fromCharCode(0xfeff);
    expect(readSetupCfgName(`[metadata]\n${bom}name = secret\n`)).toEqual({ kind: 'none' });
  });
});

describe('setup.py: uncertain is unread', () => {
  test('CR-only line endings end a comment', () => {
    expect(readSetupPyName('# packaging\rfrom setuptools import setup\rsetup(name="secret-cr")\r')).toEqual({
      kind: 'name',
      name: 'secret-cr',
    });
  });

  test('a name= inside a lambda at the top level of the call is not a keyword argument: unread', () => {
    expect(readSetupPyName('setup(h=lambda a, name="fake", b=1: 0, **kw)\n').kind).toBe('unread');
    expect(readSetupPyName('setup(h=lambda a, name="fake", b=1: 0, name="real")\n').kind).toBe('unread');
    // A lambda inside brackets cannot hold a top-level comma.
    expect(readSetupPyName('setup(cmdclass={"x": lambda a, name="fake": 0}, name="real")\n')).toEqual({
      kind: 'name',
      name: 'real',
    });
  });

  test('a fullwidth name keyword is the same identifier to Python: unread, not none', () => {
    const fullwidth = String.fromCharCode(0xff4e, 0xff41, 0xff4d, 0xff45);
    expect(readSetupPyName(`setup(${fullwidth}="secret")\n`).kind).toBe('unread');
  });

  test('any non-ASCII character outside strings and comments is unread', () => {
    const eAcute = String.fromCharCode(0xe9);
    expect(readSetupPyName(`caf${eAcute} = 1\nsetup(name="acme-auth")\n`).kind).toBe('unread');
    // Inside a string or a comment it is only text.
    expect(readSetupPyName(`# caf${eAcute}\nsetup(name="acme-auth", author="Ren${eAcute}e")\n`)).toEqual({
      kind: 'name',
      name: 'acme-auth',
    });
  });

  test('an f-string whose braces this reader cannot close may nest quotes: unread', () => {
    expect(readSetupPyName('setup(description=f"{meta["summary"]}", name="acme-auth")\n').kind).toBe('unread');
    expect(readSetupPyName('X = f"{d["k"]}"\nsetup()\n').kind).toBe('unread');
    // A balanced f-string is one token like any other string.
    expect(readSetupPyName('print(f"building {VERSION} {{literal}}")\nsetup(name="acme-auth")\n')).toEqual({
      kind: 'name',
      name: 'acme-auth',
    });
  });

  test('brackets that do not balance are unread', () => {
    expect(readSetupPyName('x = 1)\nsetup(name="acme-auth")\n').kind).toBe('unread');
    expect(readSetupPyName('x = [1\nsetup(name="acme-auth")\n').kind).toBe('unread');
  });

  test('a nested setup( call is read once, in one pass', () => {
    expect(readSetupPyName('setup(name="outer", x=setup(name="outer"))\n')).toEqual({ kind: 'name', name: 'outer' });
    expect(readSetupPyName('setup(name="outer", x=setup(name="inner"))\n').kind).toBe('unread');
  });

  test('1 MiB of nested setup( calls returns quickly and never throws', () => {
    const depth = Math.floor((1024 * 1024) / 7);
    const source = 'setup('.repeat(depth) + ')'.repeat(depth);
    const started = Date.now();
    const result = readSetupPyName(source);
    // Generous: the pass is linear, and this machine can be slow.
    expect(Date.now() - started).toBeLessThan(5000);
    expect(['unread', 'none']).toContain(result.kind);
  });

  test('a file past the work bound is unread with a reason, whatever it holds', () => {
    const source = `setup(name="acme-auth")\n${'x = [1, 2, 3]\n'.repeat(40000)}`;
    const result = readSetupPyName(source);
    expect(result.kind).toBe('unread');
    expect(result.kind === 'unread' ? result.reason : '').toContain('too large');
  });
});
