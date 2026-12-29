"""Command line: vyfocus report | compare | check | strip | status | serve | mcp"""
import argparse
import json
import os
import sys

from . import __version__
from .compare import as_text, compare
from .config import ConfigError, load, load_file


def _read(path):
    return load(sys.stdin.read()) if path == '-' else load_file(path)


def _write(path, text):
    if path == '-':
        sys.stdout.write(text)
        return
    with open(path, 'w', encoding='utf-8') as f:
        f.write(text)
    print(f'wrote {path}', file=sys.stderr)


def _report(args):
    from . import report
    tree = _read(args.config)
    form = args.format or ('md' if args.output.endswith('.md') else 'json' if args.output.endswith('.json') else 'html')
    _write(args.output, {'html': report.html, 'md': report.markdown, 'json': report.as_json}[form](tree))
    return 0


def _compare(args):
    result = compare(_read(args.old), _read(args.new))
    print(json.dumps(result, indent=1) if args.json else as_text(result))
    return int(result['access_changed' if args.access else 'changed'])


def _check(args):
    from .check import as_text as text, check
    result = check(_read(args.config), args.source, args.destination, args.protocol, args.port)
    print(json.dumps(result, indent=1) if args.json else text(result))
    return int(result['verdict'] != 'accept')


def _mcp(args):
    try:
        from .assistant import Files, server
    except ImportError as e:
        raise ConfigError(f'"mcp" needs the web packages: pip install "vyfocus[web]" ({e.name} is missing)') from None
    trees = {os.path.splitext(os.path.basename(c))[0]: load_file(c) for c in args.config}
    server(Files(trees)).run('stdio')
    return 0


def _strip(args):
    _write(args.output, json.dumps(_read(args.config), indent=1) + '\n')
    return 0


def _status(args):
    from .status import collect
    found = collect()
    if not found:
        raise ConfigError('nothing could be read; run this on the router, as root')
    print(json.dumps(found))
    return 0


def _serve(args):
    try:
        from .server import run
    except ImportError as e:
        raise ConfigError(f'"serve" needs the web packages: pip install "vyfocus[web]" ({e.name} is missing)') from None
    run(args.host, args.port)
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(prog='vyfocus', description='Read-only view of a VyOS config')
    parser.add_argument('--version', action='version', version=__version__)
    commands = parser.add_subparsers(dest='command', required=True)
    formats = 'output of `show configuration json`, `set` lines or a config.boot; - reads stdin'

    c = commands.add_parser('report', help='write a report as one HTML file (or Markdown, JSON)')
    c.add_argument('config', help=formats)
    c.add_argument('-o', '--output', default='-', help='file to write; .md and .json select the format (default: stdout)')
    c.add_argument('-f', '--format', choices=('html', 'md', 'json'))
    c.set_defaults(run=_report)

    c = commands.add_parser('compare', help='what changes between two configs',
                            description='Exit code: 0 no change, 1 something changed, 2 error')
    c.add_argument('old', help=formats)
    c.add_argument('new')
    c.add_argument('--access', action='store_true', help='exit with 1 only if who may reach what changes')
    c.add_argument('--json', action='store_true')
    c.set_defaults(run=_compare)

    c = commands.add_parser('status', help='on the router: rule counters, leases, VPNs and more, for the web version')
    c.set_defaults(run=_status)

    c = commands.add_parser('check', help='may one address open a connection to another?',
                            description='Exit code: 0 allowed, 1 not (or not always), 2 error')
    c.add_argument('config', help=formats)
    c.add_argument('source', help='address that opens the connection')
    c.add_argument('destination')
    c.add_argument('port', nargs='?', type=int)
    c.add_argument('-p', '--protocol', default='tcp', help='tcp (default), udp, ping, ...')
    c.add_argument('--json', action='store_true')
    c.set_defaults(run=_check)

    c = commands.add_parser('mcp', help='answer the questions of an LLM (MCP over stdin and stdout)')
    c.add_argument('config', nargs='+', help='configs; the file name becomes the name of the router')
    c.set_defaults(run=_mcp)

    c = commands.add_parser('strip', help='remove the secrets from a config, output as JSON')
    c.add_argument('config', help=formats)
    c.add_argument('-o', '--output', default='-')
    c.set_defaults(run=_strip)

    c = commands.add_parser('serve', help='run the web page')
    c.add_argument('--host', default='127.0.0.1')
    c.add_argument('--port', type=int, default=8080)
    c.set_defaults(run=_serve)

    args = parser.parse_args(argv)
    try:
        return args.run(args)
    except ConfigError as e:
        print(f'vyfocus: {e}', file=sys.stderr)
    except BrokenPipeError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 0
    except OSError as e:
        print(f'vyfocus: {e.filename}: {e.strerror}', file=sys.stderr)
    return 2
