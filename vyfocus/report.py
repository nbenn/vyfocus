"""Report from a config tree: one HTML file, Markdown or JSON"""
import json
import pkgutil

from .config import ConfigError
from .model import box_text, build

MARKER = '<!--data-->'


def page():
    """The web page (built from frontend/). Loads its data from the server"""
    try:
        return pkgutil.get_data('vyfocus', 'web/index.html').decode('utf-8')
    except (OSError, AttributeError):
        raise ConfigError('the web page is not built: run "npm ci && npm run build" in frontend/') from None


def html(tree):
    """The same page with the data inside: works without a server and loads nothing"""
    data = json.dumps(build(tree)).replace('<', '\\u003c')
    before, marker, after = page().partition(MARKER)
    if not marker:
        raise ConfigError('the web page has no place for the data')
    return f'{before}<script id="data" type="application/json">{data}</script>{after}'


def as_json(tree):
    return json.dumps(build(tree), indent=1) + '\n'


# --- Markdown --------------------------------------------------------------

KINDS = {'all': '**all**', 'some': '*some*', 'except': '**all** except', 'none': '', 'unclear': '**?**'}


def _table(head, rows):
    def cell(value):
        return str(value or '').replace('|', '\\|').replace('\n', ' ')
    if not rows:
        return ['Nothing configured.', '']
    return ['| ' + ' | '.join(head) + ' |', '|' + '---|' * len(head),
            *('| ' + ' | '.join(map(cell, r)) + ' |' for r in rows), '']


def _item(i):
    return f"{i['text']} ({i['name']})" if i['name'] else i['text']


def _side(entries):
    return ', '.join(('not ' if e['not'] else '') + ', '.join(_item(i) for i in e['items']) for e in entries)


def markdown(tree):
    m = build(tree)
    out = [f"# {m['host']}", '', '## Networks', '']
    out += _table(['Interface', 'Description', 'Zone', 'Addresses', 'DHCP', 'DNS server handed out'], [
        (n['interface'], n['description'] + (' (disabled)' if n['disabled'] else ''), n['zone'],
         ', '.join(n['addresses']), ', '.join(n['dhcp']), ', '.join(n['dns'])) for n in m['networks']])
    out += ['## Who may reach what', '']
    if not any(z['real'] for z in m['zones']):
        out += ['This config has no firewall zones, so this is by interface.', '']
    for family, access in m['access'].items():
        zones = [z['name'] for z in m['zones']]
        cells = {(c['from'], c['to']): c for c in access['cells']}
        out += [f"### {'IPv4' if family == 'ipv4' else 'IPv6'}", '', 'Rows start the connection.', '']
        out += _table(['from \\ to', *zones], [
            [f'**{a}**', *(KINDS[cells[a, b]['kind']] + (' (!)' if cells[a, b]['cautions'] else '') for b in zones)]
            for a in zones])
        for c in access['cells']:
            if c['kind'] in ('all', 'none') and not c['cautions'] and not c['replies_blocked']:
                continue
            out += [f"**{c['from']} → {c['to']}** ({c['reason']}" + (f", rule set {c['ruleset']}" if c['ruleset'] else '')
                    + ')', '']
            out += [f'- blocked: {box_text(b)}' for b in c['blocked']] or [f'- {box_text(b)}' for b in c['allowed']]
            out += [f'- not interpreted: {x}' for x in c['unclear']] + [f'- (!) {x}' for x in c['cautions']]
            out += ['- (!) replies to some of this are blocked'] * bool(c['replies_blocked']) + ['']
    out += ['## Address translation (NAT)', '']
    out += _table(['', 'What', 'Interface', 'From', 'To', 'Becomes'], [
        (f"{r['direction']} {r['number']}", r['description'] + (' (disabled)' if r['disabled'] else ''), r['interface'],
         _side(r['source']) or 'any',
         ' '.join(x for x in (r['protocol'], _side(r['destination']) or 'any',
                              'port ' + _side(r['ports']) if r['ports'] else '') if x),
         'unchanged' if r['exclude'] else (_item(r['address']) if r['address'] else '')
         + (f" port {r['port']}" if r['port'] else '')) for r in m['nat']])
    out += ['## Fixed addresses (DHCP)', '']
    out += _table(['Network', 'Host', 'Address', 'MAC'], [
        (n['name'], h['name'], h['address'], h['mac']) for n in m['dhcp'] for s in n['subnets'] for h in s['hosts']])
    out += ['## DNS and time', '']
    f = m['dns']['forwarding']
    if f:
        out += [f"- DNS answers on {', '.join(map(_item, f['listen'])) or 'nothing'}, asks "
                f"{', '.join(f['servers']) or 'the root servers'}"]
        out += [f"- `{d['name']}` is asked at {', '.join(map(_item, d['servers']))}" for d in f['domains']]
    out += [f"- Dynamic DNS: {', '.join(d['hosts'])} at {d['service']}" for d in m['dns']['dynamic']]
    out += [f"- Time from {', '.join(s['name'] for s in m['ntp']['servers']) or 'nowhere'}", '']
    out += ['## VPN (WireGuard)', '']
    out += _table(['Interface', 'Peer', 'Addresses', 'Endpoint'], [
        (w['name'], q['name'], ', '.join(q['allowed']), q['endpoint']) for w in m['wireguard'] for q in w['peers']])
    out += ['## Routes', '']
    out += _table(['Network', 'Via'], [(r['network'], ', '.join(map(_item, r['via']))) for r in m['routing']['static']])
    if m['routing']['bgp']:
        out += [f"BGP, AS {m['routing']['bgp']['as']}:", '']
        out += _table(['Neighbour', 'Address', 'AS'], [
            (n['description'], n['address'], n['as']) for n in m['routing']['bgp']['neighbors']])
    for table in m['tables']:
        out += [f"## {table['title']}", '']
        out += _table([*table['keys'], 'Description', *table['columns'], 'More'], [
            (*r['names'][:-1], (r['names'] or [''])[-1] + (' (disabled)' if r['disabled'] else ''), r['description'],
             *(', '.join(c) for c in r['cells']), '; '.join(r['more'])) if table['keys'] else
            (r['description'], *(', '.join(c) for c in r['cells']), '; '.join(r['more'])) for r in table['rows']])
    out += ['## Not interpreted', '', 'Settings without a place above, as they are in the config.', '', '```',
            *(line for s in m['rest'] for line in s['lines']), '```']
    return '\n'.join(out) + '\n'
