"""Sections of the config that are plain lists: which table on which page, and its columns.

A table is (page, title, path, names of the keys, {column: path below the item}).
In paths, * stands for any name and ... for everything below. Whatever an item
has that no column asks for is shown in its row as well (`more`), so a missing
column loses nothing.
"""
from .config import set_lines

_RULE = {'Action': 'action', 'From': 'source ...', 'To': 'destination ...', 'Protocol': 'protocol'}
_PEER = {'Area': 'area', 'Cost': 'cost', 'Passive': 'passive ...', 'Type': 'network', 'Priority': 'priority'}
_RIP = {'Split horizon': 'split-horizon ...'}
_NAT = {'Protocol': 'protocol', 'From': 'source ...', 'To': 'destination ...', 'Becomes': 'translation ...'}

TABLES = [
    ('vpn', 'IPsec connections', 'vpn ipsec site-to-site peer *', ['Peer'], {
        'Remote address': 'remote-address', 'Local address': 'local-address', 'Login': 'authentication mode',
        'Networks here': 'tunnel * local prefix', 'Networks there': 'tunnel * remote prefix',
        'Tunnel interface': 'vti bind', 'IKE group': 'ike-group', 'ESP group': 'default-esp-group'}),
    ('vpn', 'IPsec remote access', 'vpn ipsec remote-access connection *', ['Connection'], {
        'Local address': 'local-address', 'IKE group': 'ike-group', 'ESP group': 'esp-group', 'Pool': 'pool'}),
    ('vpn', 'IKE groups', 'vpn ipsec ike-group *', ['Group'], {
        'Version': 'key-exchange', 'Lifetime': 'lifetime', 'Encryption': 'proposal * encryption',
        'Hash': 'proposal * hash', 'DH group': 'proposal * dh-group', 'Dead peer': 'dead-peer-detection ...'}),
    ('vpn', 'ESP groups', 'vpn ipsec esp-group *', ['Group'], {
        'Lifetime': 'lifetime', 'Encryption': 'proposal * encryption', 'Hash': 'proposal * hash', 'PFS': 'pfs'}),
    ('vpn', 'OpenVPN', 'interfaces openvpn *', ['Interface'], {
        'Mode': 'mode', 'Protocol': 'protocol', 'Port': 'local-port', 'Remote': 'remote-host',
        'Network': 'server subnet', 'Clients': 'server client *', 'Encryption': 'encryption ...'}),
    ('vpn', 'L2TP', 'vpn l2tp remote-access', [], {
        'Outside address': 'outside-address', 'Pool': 'client-ip-pool * range', 'Login': 'authentication mode'}),
    ('vpn', 'OpenConnect', 'vpn openconnect', [], {
        'Listens on': 'listen-address', 'Login': 'authentication mode ...', 'Routes': 'network-settings push-route'}),
    ('vpn', 'SSTP', 'vpn sstp', [], {'Port': 'port', 'Pool': 'client-ip-pool * range', 'Login': 'authentication mode'}),

    ('routing', 'Failover routes', 'protocols failover route *', ['Network'], {
        'Via': 'next-hop *', 'Checked at': 'next-hop * check target *', 'Metric': 'next-hop * metric'}),
    ('routing', 'OSPF', 'protocols ospf', [], {
        'Router ID': 'parameters router-id', 'Redistributes': 'redistribute *',
        'Passive by default': 'passive-interface'}),
    ('routing', 'OSPF areas', 'protocols ospf area *', ['Area'], {'Networks': 'network', 'Type': 'area-type ...'}),
    ('routing', 'OSPF interfaces', 'protocols ospf interface *', ['Interface'], _PEER),
    ('routing', 'OSPFv3 areas', 'protocols ospfv3 area *', ['Area'], {'Ranges': 'range *', 'Type': 'area-type ...'}),
    ('routing', 'OSPFv3 interfaces', 'protocols ospfv3 interface *', ['Interface'], _PEER),
    ('routing', 'OSPFv3', 'protocols ospfv3', [], {
        'Router ID': 'parameters router-id', 'Redistributes': 'redistribute *'}),
    ('routing', 'IS-IS interfaces', 'protocols isis interface *', ['Interface'], {
        'Circuit': 'circuit-type', 'Metric': 'metric', 'Passive': 'passive'}),
    ('routing', 'IS-IS', 'protocols isis', [], {'Net': 'net', 'Level': 'level'}),
    ('routing', 'RIP interfaces', 'protocols rip interface *', ['Interface'], _RIP),
    ('routing', 'RIP', 'protocols rip', [], {
        'Networks': 'network', 'Neighbours': 'neighbor', 'Redistributes': 'redistribute *'}),
    ('routing', 'BFD', 'protocols bfd peer *', ['Peer'], {
        'Profile': 'profile', 'Source': 'source ...', 'Interval': 'interval ...', 'Multihop': 'multihop'}),
    ('routing', 'VRFs', 'vrf name *', ['VRF'], {'Table': 'table', 'VNI': 'vni'}),
    ('routing', 'Multicast (PIM)', 'protocols pim interface *', ['Interface'], {}),
    ('routing', 'MPLS', 'protocols mpls', [], {'Interfaces': 'interface', 'LDP on': 'ldp interface'}),

    ('policies', 'Route maps', 'policy route-map * rule *', ['Name', 'Rule'], {
        'Action': 'action', 'Matches': 'match ...', 'Sets': 'set ...'}),
    ('policies', 'Prefix lists', 'policy prefix-list * rule *', ['Name', 'Rule'], {
        'Action': 'action', 'Prefix': 'prefix', 'From /': 'ge', 'To /': 'le'}),
    ('policies', 'Prefix lists, IPv6', 'policy prefix-list6 * rule *', ['Name', 'Rule'], {
        'Action': 'action', 'Prefix': 'prefix', 'From /': 'ge', 'To /': 'le'}),
    ('policies', 'Access lists', 'policy access-list * rule *', ['Name', 'Rule'], _RULE),
    ('policies', 'Access lists, IPv6', 'policy access-list6 * rule *', ['Name', 'Rule'], _RULE),
    *(('policies', title, f'policy {kind} * rule *', ['Name', 'Rule'], {'Action': 'action', 'Pattern': 'regex'})
      for kind, title in (('as-path-list', 'AS path lists'), ('community-list', 'Community lists'),
                          ('extcommunity-list', 'Extended community lists'),
                          ('large-community-list', 'Large community lists'))),
    *(('policies', title, f'policy {kind} * rule *', ['Name', 'Rule'], _RULE | {'Sets': 'set ...'})
      for kind, title in (('route', 'Policy routes'), ('route6', 'Policy routes, IPv6'))),
    *(('policies', title, f'policy {kind} rule *', ['Rule'], {
        'From': 'source ...', 'To': 'destination ...', 'Arrives at': 'inbound-interface', 'Sets': 'set ...'})
      for kind, title in (('local-route', "The router's own traffic"),
                          ('local-route6', "The router's own traffic, IPv6"))),

    ('nat', 'IPv6 source (NAT66)', 'nat66 source rule *', ['Rule'],
     {'Leaves through': 'outbound-interface name'} | _NAT),
    ('nat', 'IPv6 destination (NAT66)', 'nat66 destination rule *', ['Rule'],
     {'Arrives at': 'inbound-interface name'} | _NAT),
    ('nat', 'IPv6 to IPv4 (NAT64)', 'nat64 source rule *', ['Rule'], {
        'From': 'source prefix', 'Becomes': 'translation pool * address', 'Ports': 'translation pool * port'}),
    ('nat', 'Carrier-grade NAT', 'nat cgnat rule *', ['Rule'], {
        'From pool': 'source pool', 'Becomes pool': 'translation pool'}),
    ('nat', 'Carrier-grade NAT, pools inside', 'nat cgnat pool internal *', ['Pool'], {'Range': 'range'}),
    ('nat', 'Carrier-grade NAT, pools outside', 'nat cgnat pool external *', ['Pool'], {
        'Range': 'range *', 'Ports': 'external-port-range', 'Per user': 'per-user-limit ...'}),

    ('availability', 'VRRP', 'high-availability vrrp group *', ['Group'], {
        'Interface': 'interface', 'Shared address': 'address *', 'ID': 'vrid', 'Priority': 'priority',
        'Keeps the role': 'no-preempt', 'Watches': 'track interface'}),
    ('availability', 'VRRP sync groups', 'high-availability vrrp sync-group *', ['Group'], {'Members': 'member'}),
    ('availability', 'Virtual servers', 'high-availability virtual-server *', ['Name'], {
        'Address': 'address', 'Port': 'port', 'Protocol': 'protocol', 'Servers': 'real-server *',
        'Method': 'algorithm'}),
    ('availability', 'Connection tracking sync', 'service conntrack-sync', [], {
        'Interfaces': 'interface *', 'Follows': 'failover-mechanism ...', 'Protocols': 'accept-protocol'}),
    ('availability', 'WAN health checks', 'load-balancing wan interface-health *', ['Interface'], {
        'Next hop': 'nexthop', 'Pings': 'test * target', 'Failures': 'failure-count', 'Successes': 'success-count'}),
    ('availability', 'WAN load balancing', 'load-balancing wan rule *', ['Rule'], {
        'Arrives at': 'inbound-interface', 'From': 'source ...', 'To': 'destination ...', 'Protocol': 'protocol',
        'Leaves through': 'interface ...', 'Failover only': 'failover', 'Excluded': 'exclude'}),
    ('availability', 'HAProxy services', 'load-balancing haproxy service *', ['Service'], {
        'Listens on': 'listen-address *', 'Port': 'port', 'Mode': 'mode', 'Backend': 'backend',
        'Certificate': 'ssl certificate'}),
    ('availability', 'HAProxy backends', 'load-balancing haproxy backend *', ['Backend'], {
        'Method': 'balance', 'Mode': 'mode', 'Servers': 'server * address', 'Ports': 'server * port'}),
    ('availability', 'Traffic shaping, interfaces', 'qos interface *', ['Interface'], {
        'Incoming': 'ingress', 'Outgoing': 'egress'}),
    ('availability', 'Traffic shaping, policies', 'qos policy * *', ['Kind', 'Policy'], {
        'Bandwidth': 'bandwidth', 'Classes': 'class ...', 'Default': 'default ...'}),

    ('system', 'Users', 'system login user *', ['User'], {
        'Name': 'full-name', 'SSH keys': 'authentication public-keys *', 'Group': 'operator group'}),
    ('system', 'SSH', 'service ssh', [], {
        'Listens on': 'listen-address', 'Port': 'port', 'No passwords': 'disable-password-authentication',
        'Only for': 'access-control allow ...'}),
    ('system', 'Web API', 'service https', [], {
        'Listens on': 'listen-address', 'Port': 'port', 'Only for': 'allow-client address'}),
    ('system', 'SNMP', 'service snmp', [], {
        'Listens on': 'listen-address *', 'Contact': 'contact', 'Location': 'location'}),
    ('system', 'Logs sent to', 'system syslog remote *', ['Server'], {
        'Port': 'port', 'Protocol': 'protocol', 'What': 'facility ...'}),
    ('system', 'Certificate authorities', 'pki ca *', ['Name'], {'Used by the system': 'system-install'}),
    ('system', 'Certificates', 'pki certificate *', ['Name'], {
        'Names': 'acme domain-name', 'Issued by': 'acme url', 'Revoked': 'revoke'}),
    ('system', 'Containers', 'container name *', ['Name'], {
        'Image': 'image', 'Network': 'network *', 'Address': 'network * address', 'Ports': 'port ...',
        'Folders': 'volume * source', 'Memory': 'memory', 'Host network': 'allow-host-networks',
        'Privileged': 'privileged'}),
    ('system', 'Container networks', 'container network *', ['Name'], {'Prefix': 'prefix', 'VRF': 'vrf'}),
    ('system', 'Scheduled tasks', 'system task-scheduler task *', ['Task'], {
        'Runs': 'executable path', 'Every': 'interval', 'Cron': 'crontab-spec'}),
    ('system', 'Config archive', 'system config-management', [], {
        'Versions kept': 'commit-revisions', 'Copied to': 'commit-archive location *'}),

    ('services', 'IPv6 router advertisements', 'service router-advert interface *', ['Interface'], {
        'Prefixes': 'prefix *', 'DNS servers': 'name-server', 'Addresses by DHCP': 'managed-flag',
        'Other by DHCP': 'other-config-flag'}),
    ('services', 'DHCP relay', 'service dhcp-relay', [], {
        'Servers': 'server', 'Listens on': 'listen-interface', 'Asks through': 'upstream-interface',
        'Interfaces': 'interface'}),
    ('services', 'mDNS repeater', 'service mdns repeater', [], {
        'Interfaces': 'interface', 'Services': 'allow-service'}),
    ('services', 'Broadcast relay', 'service broadcast-relay id *', ['ID'], {
        'Interfaces': 'interface', 'Port': 'port', 'From address': 'address'}),
    ('services', 'PPPoE server', 'service pppoe-server', [], {
        'Interfaces': 'interface *', 'Pool': 'client-ip-pool * range', 'Gateway': 'gateway-address',
        'Login': 'authentication mode'}),
    ('services', 'Flow tables', 'firewall flowtable *', ['Name'], {'Interfaces': 'interface', 'Done by': 'offload'}),
    ('services', 'Discovery (LLDP)', 'service lldp', [], {'Interfaces': 'interface *'}),
]
OFF = ('disable', 'shutdown')


def tables(reader):
    """Fills the tables from the config; those without rows are left out"""
    out = []
    # Lists before the settings around them: those would swallow the lists as `more`
    for page, title, path, keys, columns in sorted(TABLES, key=lambda t: not t[3]):
        rows = [_row(names, node, columns) for names, node in _find(reader, path.split()) if node.tree or keys]
        rows = [r for r in rows if keys or any(r['cells']) or r['more']]
        used = [i for i in range(len(columns)) if any(r['cells'][i] for r in rows)]
        for r in rows:
            r['cells'] = [r['cells'][i] for i in used]
        if rows:
            out.append({'page': page, 'title': title, 'path': path, 'keys': keys,
                        'columns': [list(columns)[i] for i in used], 'rows': rows})
    order = [t[1] for t in TABLES]
    return sorted(out, key=lambda t: order.index(t['title']))


def _row(names, node, columns):
    row = {'names': names, 'description': node.one('description'),
           'disabled': any([node.flag(x) for x in OFF if x in node.tree]),
           'cells': [_values(node, path.split()) for path in columns.values()]}
    row['more'] = set_lines(node.rest())
    node.done()
    return row


def _find(reader, path, names=()):
    """All (names for the *, Reader) that a path leads to"""
    if '*' not in path:
        return [(list(names), reader.at(*path))]
    i = path.index('*')
    return [x for name, node in reader.items(*path[:i]) for x in _find(node, path[i + 1:], names + (name,))]


def _values(node, path):
    """Values of a setting. One without a value, such as `passive`, is `yes`"""
    if path[-1] == '...':
        found = []
        for _, sub in _find(node, path[:-1]):
            found += set_lines(sub.rest())
            sub.done()
        return found or (['yes'] if node.flag(*path[:-1]) else [])
    if path[-1] == '*':
        return list(dict.fromkeys(n for _, sub in _find(node, path[:-1]) for n, _ in sub.items()))
    out = []
    for _, sub in _find(node, [*path[:-1]]):
        if path[-1] in sub.tree:
            out += sub.all(path[-1]) or ['yes']
    return list(dict.fromkeys(out))
