"""Runs inside VyOS, as root: plays the devices around the router, and tries who reaches whom.

    guest.py traffic   makes the devices, tries all connections, asks for an address, fails to log in
    guest.py status    runs the exporter by hand: how long it takes, and every answer of VyOS, to see why something is missing

The devices are network namespaces of Linux on the second port of each cable. For the router they are other computers.
"""
import collections
import concurrent.futures
import json
import os
import re
import select
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
FROM = {}  # address -> namespace, '' for the router
WAIT = 2


def sh(*command, check=True, **more):
    done = subprocess.run(command, capture_output=True, text=True, **more)
    if check and done.returncode:
        raise SystemExit(f"{' '.join(command)}: {done.stdout}{done.stderr}")
    return done.stdout + done.stderr


def send(url, name, data):
    text = data if isinstance(data, str) else json.dumps(data)
    urllib.request.urlopen(urllib.request.Request(f'{url}/{name}', text.encode(), method='PUT'), timeout=30).close()


def ports():
    """MAC address -> name of the interface"""
    out = {}
    for name in os.listdir('/sys/class/net'):
        with open(f'/sys/class/net/{name}/address') as f:
            if '.' not in name:
                out[f.read().strip()] = name
    return out


def build(lab):
    known, trunks = ports(), {}
    for net, (port, vlan, router, devices) in lab['networks'].items():
        space = net.removesuffix('6')
        gateway, length = router.split('/')
        if space not in FROM.values():
            sh('ip', 'netns', 'add', space)
            sh('ip', '-n', space, 'link', 'set', 'lo', 'up')
            if port not in trunks:
                trunks[port] = space
                sh('ip', 'link', 'set', known[lab['cables'][port]], 'netns', space, 'name', 'lab0')
                sh('ip', '-n', space, 'link', 'set', 'lab0', 'up')
            if vlan:
                sh('ip', '-n', trunks[port], 'link', 'add', 'link', 'lab0', 'name', f'lab{vlan}', 'type', 'vlan', 'id', str(vlan))
                if trunks[port] != space:
                    sh('ip', '-n', trunks[port], 'link', 'set', f'lab{vlan}', 'netns', space)
                sh('ip', '-n', space, 'link', 'set', f'lab{vlan}', 'up')
        device = f'lab{vlan}' if vlan else 'lab0'
        for address in devices:
            six = ['nodad'] if ':' in address else []
            sh('ip', '-n', space, 'addr', 'add', f'{address}/{length}', 'dev', device, *six)
            FROM[address] = space
        sh('ip', '-n', space, *(['-6'] if ':' in gateway else []), 'route', 'add', 'default', 'via', gateway)
        FROM[gateway] = ''
    wg = lab.get('wireguard')
    if wg:
        # Made on the outside and moved in, it keeps sending its packets from there
        sh('ip', 'netns', 'add', wg['name'])
        sh('ip', '-n', wg['behind'], 'link', 'add', 'labwg', 'type', 'wireguard')
        sh('ip', '-n', wg['behind'], 'link', 'set', 'labwg', 'netns', wg['name'])
        inside = ('ip', 'netns', 'exec', wg['name'])
        public = sh('wg', 'show', 'wg0', 'public-key').strip()
        sh(*inside, 'wg', 'set', 'labwg', 'private-key', '/dev/stdin', 'peer', public, 'allowed-ips', '0.0.0.0/0',
           'endpoint', wg['endpoint'], input=wg['key'] + '\n')
        sh('ip', '-n', wg['name'], 'addr', 'add', f"{wg['address']}/32", 'dev', 'labwg')
        sh('ip', '-n', wg['name'], 'link', 'set', 'labwg', 'up')
        sh('ip', '-n', wg['name'], 'route', 'add', 'default', 'dev', 'labwg')
        FROM[wg['address']], FROM[wg['router']] = wg['name'], ''
    # The kernel limits how often it says that something is rejected
    sh('sysctl', '-w', 'net.ipv4.icmp_ratelimit=0', 'net.ipv4.icmp_msgs_per_sec=100000', 'net.ipv6.icmp.ratelimit=0', check=False)


def inside(space, *command, **more):
    return subprocess.Popen([*(('ip', 'netns', 'exec', space) if space else ()), sys.executable, os.path.abspath(__file__),
                             *command], text=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE, **more)


# --- in the namespace of a device ------------------------------------------

def kind(address, protocol):
    return (socket.AF_INET6 if ':' in address else socket.AF_INET), (
        socket.SOCK_STREAM if protocol == 'tcp' else socket.SOCK_DGRAM)


def listen():
    """Answers on every address and port in the list from stdin. Says which ones something else has already"""
    found, busy = {}, []
    for address, protocol, port in json.loads(sys.stdin.readline()):
        s = socket.socket(*kind(address, protocol))
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind((address, port))
            if protocol == 'tcp':
                s.listen(100)
            found[s.fileno()] = s, protocol
        except OSError:
            busy.append([address, protocol, port])
    print(json.dumps(busy), flush=True)
    waiting = select.poll()
    for number in found:
        waiting.register(number, select.POLLIN)
    waiting.register(sys.stdin, select.POLLIN | select.POLLHUP)
    while True:
        for number, _ in waiting.poll():
            if number not in found:
                return  # stdin is closed: the end
            s, protocol = found[number]
            try:
                if protocol == 'tcp':
                    s.accept()[0].close()
                else:
                    s.sendto(b'here', s.recvfrom(100)[1])
            except OSError:
                pass


def attempt(probe):
    source, target, protocol = probe['source'], probe['target'], probe['protocol']
    if protocol == 'ping':
        answer = sh('ping', '-n', '-c', '1', '-W', str(WAIT), '-I', source, target, check=False)
        return 'accept' if ' 0% packet loss' in answer else 'reject' if re.search('unreachable|prohibited', answer, re.I) else 'drop'
    s = socket.socket(*kind(target, protocol))
    s.settimeout(WAIT)
    try:
        s.bind((source, 0))
        s.connect((target, probe['port']))
        if protocol == 'udp':
            s.send(b'hello?')
            s.recv(100)
        s.getpeername()  # an error if there is no connection: once in a while, connect() doesn't tell that it was rejected
        return 'accept'
    except TimeoutError:
        return 'drop'
    except OSError:
        return 'reject'
    finally:
        s.close()


def ask():
    todo = json.loads(sys.stdin.readline())
    with concurrent.futures.ThreadPoolExecutor(32) as pool:
        print(json.dumps([{**p, 'got': got} for p, got in zip(todo, pool.map(attempt, todo))]), flush=True)


# --- both ends -------------------------------------------------------------

def try_all(probes):
    wanted, asked = collections.defaultdict(list), collections.defaultdict(list)
    for p in probes:
        asked[FROM[p['source']]].append(p)
        entry = [p['target'], p['protocol'], p['port']]
        if p['port'] and entry not in wanted[FROM[p['target']]]:
            wanted[FROM[p['target']]].append(entry)
    servers, busy = [], []
    for space, entries in wanted.items():
        server = inside(space, 'listen')
        server.stdin.write(json.dumps(entries) + '\n')
        server.stdin.flush()
        busy += json.loads(server.stdout.readline())
        servers.append(server)
    clients = [(inside(space, 'ask'), todo) for space, todo in asked.items()]
    with concurrent.futures.ThreadPoolExecutor() as pool:
        answers = pool.map(lambda c: json.loads(c[0].communicate(json.dumps(c[1]) + '\n')[0]), clients)
        out = [p for answer in answers for p in answer]
    for server in servers:
        server.communicate()
    for p in out:
        # A real service has the port. It takes a connection, but doesn't understand the UDP packet
        if p['protocol'] == 'udp' and [p['target'], 'udp', p['port']] in busy:
            p['got'] = 'unknown'
    return out


def traffic(lab):
    build(lab)
    time.sleep(5)
    if 'lease' in lab:
        space = lab['lease']
        device = f"lab{lab['networks'][space][1] or 0}"
        # Only the lease is wanted: the script that would change the address is replaced
        with open('/tmp/lab.conf', 'w') as f:
            f.write('send host-name "visitor";\nrequest subnet-mask, routers;\n')
        print(sh('ip', 'netns', 'exec', space, 'timeout', '40', 'dhclient', '-1', '-d', '-cf', '/tmp/lab.conf', '-sf', '/bin/true',
                 '-lf', '/tmp/lab.leases', '-pf', '/tmp/lab.pid', device, check=False))
    space, router = lab['login']
    for _ in range(2):
        print(sh('ip', 'netns', 'exec', space, 'ssh', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=no',
                 '-o', 'UserKnownHostsFile=/dev/null', '-o', 'ConnectTimeout=5', f'nosuchuser@{router}', 'true', check=False))
    send(lab['files'], 'probes.json', try_all(lab['probes']))


def cost(cli):
    """CPU time of a slow and a quick round, and of finding out that an exporter is running, in seconds"""
    def used(action, times):
        before = cli._cpu()
        for _ in range(times):
            action()
        return round((cli._cpu() - before) / times, 4)
    with tempfile.TemporaryDirectory() as folder:
        options = cli.settings(cli.SETTINGS)
        del options['vyfocus']  # it doesn't know this name
        exporter = cli.Exporter({**options, 'name': 'cost', 'textfile': folder, 'state': folder})
        exporter.state.set(events={options['loki']['url']: int(time.time()) - 10})

        def slow():
            exporter.found = None
            print(exporter.round())

        def quick():
            exporter.changed = False
            print(exporter.round())
        out = {'slow': used(slow, 3), 'quick': used(quick, 10),
               'live': used(lambda: cli.numbers.collect(cli.numbers.run, exporter.found, cli.numbers.LIVE), 10)}
    out['start'] = used(lambda: sh('/config/vyfocus/vyfocus-exporter.pyz', check=False), 5)
    out['running'] = sh('pgrep', '-fc', 'vyfocus-exporter.pyz$', check=False).strip()
    # Of one core, with a round every 10 seconds and a slow one every 5 minutes
    return out | {'percent': round((out['slow'] + 29 * out['quick'] + 5 * out['start']) / 3, 2)}


def status(lab):
    sys.path.insert(0, '/config/vyfocus/vyfocus-exporter.pyz')
    from vyfocus.exporter import cli, journal, numbers
    send(lab['files'], 'cost.json', cost(cli))
    answers = {}

    def run(*command):
        start = time.time()
        answer = numbers.run(*command)
        answers[' '.join(command)[:300]] = {'seconds': round(time.time() - start, 2), 'answer': answer and answer[:200_000]}
        return answer
    now = int(time.time())
    send(lab['files'], 'numbers.json', numbers.collect(run))
    send(lab['files'], 'events.json', journal.collect(run, now - 3600, now))
    send(lab['files'], 'answers.json', answers)
    for name, command in {'exporter.log': 'journalctl -t vyfocus-exporter', 'journal.log': 'journalctl -b -n 5000',
                          'vyos.prom': 'cat /run/node_exporter/collector/vyos.prom',
                          'nft.log': 'nft list ruleset', 'units.log': 'systemctl list-units --all --no-pager --plain'}.items():
        send(lab['files'], name, sh(*command.split(), check=False))


if __name__ == '__main__':
    if sys.argv[1] in ('listen', 'ask'):
        {'listen': listen, 'ask': ask}[sys.argv[1]]()
    else:
        with open(os.path.join(HERE, 'lab.json')) as f:
            {'traffic': traffic, 'status': status}[sys.argv[1]](json.load(f))
