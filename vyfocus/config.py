"""Reads a VyOS config and removes secrets from it.

Three formats: `show configuration json` (preferred, the router has already
parsed it), `set` lines, and the config.boot file. All become the same tree of
nested dicts in which values are keys too: {'mtu': {'1500': {}}}.

`load` is the only way in, and it strips secrets before returning. Error
messages give line numbers, never the line: it could contain a secret.
"""
import json
import re
import shlex

REMOVED = '(removed)'


class ConfigError(Exception):
    pass


def load(text):
    """Config text in any of the three formats -> tree without secrets"""
    text = text.lstrip('\ufeff')
    first = next((s for s in map(str.strip, text.splitlines())
                  if s and not s.startswith(('#', '//', '/*'))), '')
    if not first:
        raise ConfigError('the config is empty')
    if first.startswith('{'):
        tree = _from_json(text)
    elif re.match(r'set\s', first):
        tree = _from_set(text)
    else:
        tree = _from_boot(text)
    if not tree:
        raise ConfigError('the config is empty')
    return strip(tree)


def load_file(path):
    try:
        with open(path, encoding='utf-8') as f:
            return load(f.read())
    except OSError as e:
        raise ConfigError(f'{path}: {e.strerror}') from None
    except UnicodeDecodeError:
        raise ConfigError(f'{path}: not a text file') from None
    except ConfigError as e:
        raise ConfigError(f'{path}: {e}') from None


# --- formats ---------------------------------------------------------------

def _from_json(text):
    try:
        data = json.loads(text)
    except json.JSONDecodeError as e:
        raise ConfigError(f'invalid JSON in line {e.lineno}') from None
    # The answer of the HTTP API wraps the config
    if isinstance(data, dict) and set(data) == {'success', 'data', 'error'}:
        data = data['data']
    return _plain(data)


def _plain(value):
    """JSON value -> tree"""
    if isinstance(value, dict):
        return {str(k): _plain(v) for k, v in value.items()}
    if isinstance(value, list):
        return {str(v): {} for v in value}
    return {} if value is None else {str(value): {}}


def _from_set(text):
    tree = {}
    for number, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        try:
            words = shlex.split(line)
        except ValueError:
            raise ConfigError(f'unbalanced quotes in line {number}') from None
        if words[0] != 'set' or len(words) < 2:
            raise ConfigError(f'line {number} is not a "set" command')
        node = tree
        for word in words[1:]:
            node = node.setdefault(word, {})
    return tree


_TOKEN = re.compile(r'''
    (?P<skip>  [ \t\r]+ | /\*.*?\*/ | (?<![^\s])//[^\n]* )
  | (?P<newline> \n )
  | (?P<brace> [{}] (?=\s|$) )
  | "(?P<double> (?:[^"\\]|\\.)* )"
  | '(?P<single> [^']* )'
  | (?P<word> [^\s"']+ )
''', re.X | re.S)


def _from_boot(text):
    tree = {}
    stack, words, line, pos = [tree], [], 1, 0

    def add():
        """Puts the words of the current line into the tree"""
        node = stack[-1]
        if len(words) > 2:
            raise ConfigError(f'cannot read line {line}')
        for word in words:
            node = node.setdefault(word, {})
        words.clear()
        return node

    while pos < len(text):
        m = _TOKEN.match(text, pos)
        if not m:
            raise ConfigError(f'cannot read line {line}')
        kind = m.lastgroup
        if kind == 'newline':
            add()
        elif kind == 'brace' and m[0] == '{':
            if not words:
                raise ConfigError(f'cannot read line {line}')
            stack.append(add())
        elif kind == 'brace':
            add()
            stack.pop()
            if not stack:
                raise ConfigError(f'unexpected }} in line {line}')
        elif kind == 'double':
            words.append(re.sub(r'\\(.)', lambda e: {'n': '\n', 't': '\t'}.get(e[1], e[1]), m[kind], flags=re.S))
        elif kind != 'skip':
            words.append(m[kind])
        line += m[0].count('\n')
        pos = m.end()
    add()
    if len(stack) > 1:
        raise ConfigError('the config ends too early, a } is missing')
    return tree


# --- secrets ---------------------------------------------------------------

# Anything whose name contains one of these words is removed ...
_SECRET = re.compile(r'(^|-)(passwords?|passwd|passphrase|secrets?|tokens?|keys?|psk|ppk|cak|ckn|credentials?'
                     r'|cisco-authentication|pin|license)(-|$)')
# ... except these: names, types and sizes, not the secrets themselves
_HARMLESS = {'public-key', 'key-name', 'key-id', 'key-exchange', 'token-type', 'secret-length', 'secret-type',
             'rsa-key-size', 'password-protected', 'disable-password-authentication', 'pin-required',
             'credentials-ttl', 'local-key', 'remote-key'}
# Second net, whatever the name: password hashes, WireGuard keys, PEM and other long blobs
_SECRET_VALUE = re.compile(r'\$\w+\$.+|[A-Za-z0-9+/]{43}=|.*-----BEGIN.*|[A-Za-z0-9+/=_-]{80,}', re.S)


def strip(tree, path=()):
    """Copy of the tree without secrets"""
    out = {}
    for name, sub in tree.items():
        here = path + (name,)
        if _is_secret(here) and not any(sub.values()):
            # Values only. With further levels below, those are looked at one by one
            out[name] = {REMOVED: {}} if sub else {}
            continue
        if path[-1:] != ('public-key',) and _SECRET_VALUE.fullmatch(name):
            name = REMOVED
        elif path[-2:] == ('service', 'snmp') and name == 'community':
            # The community's name is the password
            sub = {f'{REMOVED} {i}': s for i, s in enumerate(sub.values(), 1)}
        name = re.sub(r'://[^/@\s]+@', f'://{REMOVED}@', name)
        name = re.sub(r'(://[^\s?]+\?).+', rf'\1{REMOVED}', name)
        out.setdefault(name, {}).update(strip(sub, here))
    return out


def _is_secret(path):
    name = path[-1]
    if path[0] == 'firewall':
        # Zones, groups and rule sets may be called anything
        return path[1:3] == ('global-options', 'geoip') and name.startswith('maxmind-') and name != 'maxmind-lite'
    if name == 'value' and 'environment' in path:
        return True
    if name == 'community' and path[:3] == ('service', 'snmp', 'trap-target'):
        return True
    return name not in _HARMLESS and bool(_SECRET.search(name))


# --- output ----------------------------------------------------------------

def quote(word):
    return word if re.fullmatch(r'[\w.:/@%+,*!-]+', word) else shlex.quote(word)


def set_lines(tree, path=()):
    """Tree -> list of `set` lines (without the word set)"""
    if not tree:
        return [' '.join(map(quote, path))] if path else []
    return [line for name, sub in tree.items() for line in set_lines(sub, path + (name,))]
