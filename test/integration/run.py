"""Boots a real VyOS in QEMU and checks vyfocus against it.

    python3 -m test.integration.run vyos.iso home

Needs QEMU, Docker, dist/vyfocus-exporter.pyz (scripts/build.sh), and the packages of `.[test]` and pexpect. The ISO is only started, not
installed, and nothing of the router is kept. Everything it said ends up in the folder integration-<lab>.
"""
import argparse
import functools
import http.server
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import urllib.request

import pexpect

from test.integration import lab as labs
from test.integration.lab import FILES, HOST, LABS, MANAGEMENT, ROOT, SERVER, TOKEN
from test.integration.stack import PROMETHEUS_URL, Stack
from vyfocus.stats import Prometheus, StatsError
from vyfocus.store import Routers

PROMPT = r'vyos@[\w-]+:\S*\$ '
PORTS = ('eth0', 'eth1', 'eth2', 'eth3')
EXPORTERS = {'node': (19100, 9100), 'frr': (19342, 9342)}  # name: port on this computer, on the router


def mac(number):
    return f'00:00:5e:00:53:{number:02x}'


def qemu(iso):
    """The router gets eth0 to eth3, each on a cable with a second port for the devices, and eth4 to reach this computer.
    VyOS counts the ports in the order of the slots"""
    kvm = os.access('/dev/kvm', os.R_OK | os.W_OK)
    if not kvm:
        print('No access to /dev/kvm, this will take very long')
    out = ['qemu-system-x86_64', '-machine', 'pc', '-m', '4G', '-smp', '2', '-nographic', '-vga', 'none', '-no-reboot',
           *(['-enable-kvm', '-cpu', 'host'] if kvm else ['-cpu', 'max']), '-boot', 'd', '-cdrom', iso]

    def card(net, number):
        return ['-device', f'virtio-net-pci,netdev={net},mac={mac(number)},romfile=,bus=pci.0,addr={number + 4:#x}']
    for i in range(len(PORTS)):
        out += ['-netdev', f'hubport,id=router{i},hubid={i}', *card(f'router{i}', i)]
    forward = ''.join(f',hostfwd=tcp:127.0.0.1:{here}-:{there}' for here, there in EXPORTERS.values())
    out += ['-netdev', 'user,id=management' + forward, *card('management', 4)]
    for i in range(len(PORTS)):
        out += ['-netdev', f'hubport,id=device{i},hubid={i}', *card(f'device{i}', 5 + i)]
    return out, 1 if kvm else 15


class Files(http.server.SimpleHTTPRequestHandler):
    """The router fetches its files here and leaves its results"""

    def do_PUT(self):
        name = os.path.basename(self.path)
        with open(os.path.join(self.directory, '..', name), 'wb') as f:
            f.write(self.rfile.read(int(self.headers['Content-Length'])))
        self.send_response(200)
        self.end_headers()

    def log_message(self, *_):
        pass


class Server:
    """vyfocus itself"""

    def __init__(self, folder):
        self.log, self.data, self.process = os.path.join(folder, 'server.log'), os.path.join(folder, 'data'), None

    def start(self):
        with open(self.log, 'a') as log:
            self.process = subprocess.Popen([sys.executable, '-m', 'vyfocus', 'serve', '--port', str(SERVER)], cwd=ROOT, stdout=log,
                                            stderr=log, env={**os.environ, 'VYFOCUS_DATA': self.data, 'VYFOCUS_TOKEN': TOKEN})

    def stop(self):
        self.process.terminate()
        self.process.wait(30)


def prepare(name, folder):
    files = os.path.join(folder, 'files')
    os.makedirs(files)
    shutil.copy(os.path.join(ROOT, 'dist', 'vyfocus-exporter.pyz'), files)
    shutil.copy(os.path.join(ROOT, 'test', 'integration', 'guest.py'), files)
    lab = {k: v for k, v in LABS[name].items() if k in ('networks', 'wireguard', 'lease', 'login')}
    lab |= {'probes': labs.probes(name), 'files': f'http://{HOST}:{FILES}',
            'cables': {port: mac(5 + i) for i, port in enumerate(PORTS)}}
    texts = {'lab.json': json.dumps(lab), 'setup.sh': labs.setup(name), 'change.sh': labs.CHANGE, 'bad-hosts.txt': labs.LIST,
             'exporter.toml': labs.SETTINGS}
    shutil.copy(os.path.join(ROOT, 'deploy', 'vyos-post-commit.sh'), files)
    for file, text in texts.items():
        with open(os.path.join(files, file), 'w', encoding='utf-8') as f:
            f.write(text)
    return files


# As the comments in deploy/ say it
INSTALL = """
sudo mkdir -p /config/vyfocus /config/scripts/commit/post-hooks.d
sudo install -m 755 vyfocus-exporter.pyz /config/vyfocus/vyfocus-exporter.pyz
sudo install -m 640 -o root -g vyattacfg exporter.toml /config/vyfocus/exporter.toml
sudo install -m 755 vyos-post-commit.sh /config/scripts/commit/post-hooks.d/90-vyfocus
"""


class Router:
    def __init__(self, iso, log):
        command, self.patience = qemu(iso)
        self.console = pexpect.spawn(command[0], command[1:], encoding='utf-8', codec_errors='replace', logfile=log, timeout=60)

    def expect(self, pattern, timeout=60):
        return self.console.expect(pattern, timeout=timeout * self.patience)

    def log_in(self):
        if self.expect(['executed automatically in', '[Ll]ogin: '], 120) == 0:
            self.console.sendline('')
            self.expect('[Ll]ogin: ', 600)
        self.console.sendline('vyos')
        self.expect('[Pp]assword: ')
        self.console.sendline('vyos')
        self.expect(PROMPT)

    def do(self, command, timeout=60, check=True):
        """Its end shows up as text, since what a command prints could look like a prompt. No question mark: it opens the help"""
        assert '?' not in command
        self.console.sendline(f'if {command}; then echo "END"-0-; else echo "END"-1-; fi')
        self.expect(r'END-(\d+)-', timeout)
        code = int(self.console.match[1])
        self.expect(PROMPT)
        if check and code:
            raise RuntimeError(f'{command} ends with {code}, see console.log')

    def reach_us(self):
        """Before there is a config, only a way to fetch it"""
        self.do('ip -br link')  # for console.log: are the ports in the expected order?
        for line in ('configure', f'set interfaces ethernet {MANAGEMENT} address dhcp', 'commit', 'exit'):
            self.console.sendline(line)
            self.expect(r'vyos@[\w-]+(?:# |:\S*\$ )')
        self.do(f'for i in $(seq 30); do curl -s -o /dev/null http://{HOST}:{FILES}/lab.json && break; sleep 2; done', 120)


def read(folder, name):
    try:
        with open(os.path.join(folder, name), encoding='utf-8') as f:
            return f.read()
    except FileNotFoundError:
        return ''


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('iso')
    parser.add_argument('lab', choices=LABS)
    args = parser.parse_args()
    folder = os.path.abspath(f'integration-{args.lab}')
    shutil.rmtree(folder, ignore_errors=True)
    files = prepare(args.lab, folder)

    web = http.server.ThreadingHTTPServer(('127.0.0.1', FILES), functools.partial(Files, directory=files))
    threading.Thread(target=web.serve_forever, daemon=True).start()
    server, router = Server(folder), None
    targets = {name: (f'127.0.0.1:{here}', 'lab') for name, (here, _) in EXPORTERS.items()}
    with open(os.path.join(folder, 'console.log'), 'w', encoding='utf-8') as console_log, Stack(folder, targets) as stack:
        server.start()
        try:
            router = Router(args.iso, console_log)
            steps(router, files, server, stack)
            results = graphs(stack)
        except (pexpect.ExceptionPexpect, RuntimeError) as e:
            print(f'PROBLEM the router: {str(e).splitlines()[0]}')
            for name in ('refused', 'commit'):
                print(f'\n{name}:\n{read(folder, name).strip()}')
            print('\nThe end of console.log:\n')
            console_log.flush()
            print(re.sub(r'\x1b\[[\d;?]*[A-Za-z]', '', read(folder, 'console.log')).replace('\n\n', '\n')[-4000:])
            return 1
        finally:
            if router:
                router.console.close(force=True)
            server.stop()

    results |= {'refused': read(folder, 'refused').splitlines(), 'probes': json.loads(read(folder, 'probes.json') or '[]'),
               'cost': json.loads(read(folder, 'cost.json') or '{}'), 'asked': json.loads(read(folder, 'answers.json') or '{}'),
               'live': json.loads(read(folder, 'live.json') or 'null')}
    routers = Routers(server.data)
    names = routers.names()
    found = labs.judge(args.lab, results, routers.get(names[0]) if names else None, time.time())
    print(f'\nWhat VyOS said to the commit:\n{read(folder, "commit").strip() or "nothing"}')
    print(f'\n{len(found)} problems' if found else '\nAll fine')
    return int(bool(found))


def graphs(stack):
    """What Prometheus and Loki have"""
    def one(query, label=None):
        found = stack.prometheus(query)
        return found and (found[0]['metric'].get(label) if label else found[0]['value'][1])
    try:
        stats = Prometheus(PROMETHEUS_URL, 'node="{router}"').router('lab', only=False).now()
    except StatsError as e:
        stats = {'error': str(e)}
    return {'prometheus': {'error': one('node_textfile_scrape_error'), 'version': one('vyos_system_info', 'version')},
            'stats': stats, 'loki': stack.loki()}


def steps(router, files, server, stack):
    step('Starting VyOS')
    router.log_in()
    router.reach_us()
    step('Loading the config')
    router.do(f"cd /tmp && for f in {' '.join(sorted(os.listdir(files)))}; do curl -sfO http://{HOST}:{FILES}/$f; done")
    for line in INSTALL.strip().splitlines():
        router.do(line)
    router.do('cd')
    router.do('sg vyattacfg -c "vbash /tmp/setup.sh"', 900, check=False)
    for name in ('refused', 'commit'):
        router.do(f'curl -s -T /tmp/{name} http://{HOST}:{FILES}/{name}', check=False)
    if 'failed' in read(os.path.dirname(files), 'commit'):
        raise RuntimeError('does not accept the config, see the files refused and commit')
    step('Trying connections')
    router.do('sleep 20; sudo python3 /tmp/guest.py traffic', 900)
    router.do('sg vyattacfg -c "/config/vyfocus/vyfocus-exporter.pyz config"')  # as the commit hook does
    step('Changing the config while vyfocus is down')
    server.stop()
    router.do('sg vyattacfg -c "vbash /tmp/change.sh"', 300, check=False)
    wait(router, lambda: any(labs.COMMENT in e[3] for e in stack.loki()))  # the exporter has run in the meantime
    server.start()
    step('Waiting for the task scheduler')
    since = time.time()
    wait(router, lambda: reported(server.data, since + 5))
    step('Looking at the live view')
    with open(os.path.join(os.path.dirname(files), 'live.json'), 'w', encoding='utf-8') as f:
        json.dump(look(server.data), f)
    router.do('sudo python3 /tmp/guest.py status', 300)


def wait(router, done):
    since = time.time()
    while time.time() < since + 200 * router.patience and not done():
        time.sleep(5)


def look(data, seconds=26):
    """Like the page, which asks every 2 seconds -> the last answer"""
    name, found = Routers(data).names()[0], None
    for _ in range(seconds // 2):
        found = ask_json(f'http://127.0.0.1:{SERVER}/api/routers/{name}/live')
        time.sleep(2)
    return found


def ask_json(url):
    with urllib.request.urlopen(url, timeout=10) as r:
        return json.load(r)


def reported(data, since):
    routers = Routers(data)
    return any((routers.get(n).status() or {}).get('time', 0) > since for n in routers.names())


def step(text):
    print(f'{time.strftime("%H:%M:%S")} {text}', flush=True)


if __name__ == '__main__':
    sys.exit(main())
