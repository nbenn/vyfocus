"""Command line: vyfocus report | compare | strip | serve"""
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


def _strip(args):
    _write(args.output, json.dumps(_read(args.config), indent=1) + '\n')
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
