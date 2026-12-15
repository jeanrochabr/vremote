#!/usr/bin/env python3
"""UDP seal e2e on a GitHub-hosted runner (Windows or macOS): the PR's build against the PR's
rendezvous server and against an official older one (rustdesk-server 1.1.16), with sessions to and
from Linux peers that run the PR's build and the official 1.5.5.

  runner.py <secret.txt> <rustdesk executable> <out dir>

secret.txt: the servers' address, the password (also the control channel's token), the new
server's key and the old server's key. None of them, and no ID, is printed or kept in <out dir>.
"""
import datetime, os, platform, re, socket, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from analyze import report

WIN = platform.system() == 'Windows'
IP, PW, KEY_NEW, KEY_OSS = open(sys.argv[1]).read().split()[:4]
APP, OUT = os.path.abspath(sys.argv[2]), os.path.abspath(sys.argv[3])
RAW = OUT + '-raw'
if WIN:
    CFG = os.path.join(os.environ['APPDATA'], 'RustDesk', 'config')
    LOGS = os.path.join(os.environ['APPDATA'], 'RustDesk', 'log')
else:
    CFG = os.path.expanduser('~/Library/Preferences/com.carriez.RustDesk')
    LOGS = os.path.expanduser('~/Library/Logs/RustDesk')
SHOTS = os.path.join(RAW, 'shots')
for d in (OUT, RAW, SHOTS):
    os.makedirs(d, exist_ok=True)
T0 = time.time()
FAILS = []
MYID = ''


def scrub(text):
    for secret in (IP, PW, KEY_NEW, KEY_OSS, MYID):
        if secret:
            text = text.replace(secret, '<redacted>')
    return text


def log(msg):
    line = scrub('%7.1f %s' % (time.time() - T0, msg))
    print(line, flush=True)
    with open(os.path.join(OUT, 'timeline.txt'), 'a') as f:
        f.write(line + '\n')


def check(name, ok, detail=''):
    log('%s %s%s' % ('PASS' if ok else 'FAIL', name, ' - ' + detail if detail else ''))
    if not ok:
        FAILS.append(name)


def ctl(cmd, timeout=170):
    try:
        s = socket.create_connection((IP, 41120), timeout=20)
        s.settimeout(timeout)
        s.sendall(('%s %s\n' % (PW, cmd)).encode())
        data = b''
        while not data.endswith(b'\n'):
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
        s.close()
        return data.decode('utf-8', 'replace').strip()
    except OSError as e:
        return 'control channel failed: %s' % type(e).__name__


def write(name, text):
    with open(os.path.join(CFG, name), 'w', newline='\n') as f:
        f.write(text)


def configure(port, key, first):
    os.makedirs(CFG, exist_ok=True)
    if first:
        write('RustDesk.toml', "password = '%s'\n" % PW)
    opts = {'custom-rendezvous-server': '%s:%d' % (IP, port), 'relay-server': '%s:%d' % (IP, port + 1),
            'key': key, 'enable-lan-discovery': 'N', 'enable-check-update': 'N', 'enable-hwcodec': 'N',
            'approve-mode': 'password', 'verification-method': 'use-permanent-password'}
    write('RustDesk2.toml', "rendezvous_server = ''\nnat_type = 0\nserial = 0\n\n[options]\n"
          + ''.join("%s = '%s'\n" % kv for kv in opts.items()))
    write('RustDesk_local.toml', "[options]\nenable-udp-punch = 'Y'\n")


def start(args, name):
    # Raw output stays out of <out dir>: the app prints its arguments, the password among them.
    f = open(os.path.join(RAW, name + '.out'), 'ab')
    return subprocess.Popen([APP] + args, stdout=f, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)


def kill(p):
    if WIN:
        subprocess.run(['taskkill', '/F', '/T', '/PID', str(p.pid)], capture_output=True)
    else:
        p.kill()
    time.sleep(2)


def kill_all():
    if WIN:
        subprocess.run(['taskkill', '/F', '/T', '/IM', os.path.basename(APP)], capture_output=True)
    else:
        ps = subprocess.run(['ps', '-axo', 'pid=,comm='], capture_output=True, text=True).stdout
        for line in ps.splitlines():
            pid, _, comm = line.strip().partition(' ')
            if comm.strip().endswith('/Contents/MacOS/RustDesk'):
                try:
                    os.kill(int(pid), 9)
                except OSError:
                    pass
    time.sleep(3)


def get_id():
    for _ in range(6):
        try:
            r = subprocess.run([APP, '--get-id'], capture_output=True, text=True, timeout=60)
            m = re.search(r'\b(\d{6,12})\b', r.stdout)
            if m:
                return m.group(1)
        except subprocess.TimeoutExpired:
            pass
        time.sleep(5)
    return ''


def sniff_start(port, name):
    pcap = os.path.join(RAW, name + '.pcap')
    stop = pcap + '.stop'
    if WIN:
        p = subprocess.Popen([sys.executable, os.path.join(HERE, 'sniff.py'), IP, str(port), pcap, stop])
    else:
        route = subprocess.run(['route', '-n', 'get', IP], capture_output=True, text=True).stdout
        iface = re.search(r'interface: (\S+)', route).group(1)
        p = subprocess.Popen(['sudo', 'tcpdump', '-i', iface, '-U', '-w', pcap, 'udp', 'port', str(port)],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(3)
    return p, pcap, stop


def sniff_stop(handle):
    p, pcap, stop = handle
    if WIN:
        open(stop, 'w').close()
    else:
        subprocess.run(['sudo', 'pkill', '-INT', '-x', 'tcpdump'])
    try:
        p.wait(15)
    except subprocess.TimeoutExpired:
        p.kill()
    if not WIN:
        subprocess.run(['sudo', 'chmod', '644', pcap])
    return pcap


def logged(pattern, since):
    """Log lines with `pattern` written after `since`."""
    hits = []
    for root, _, files in os.walk(LOGS):
        for n in files:
            path = os.path.join(root, n)
            try:
                if os.path.getmtime(path) < since:
                    continue
                for line in open(path, errors='replace'):
                    if pattern not in line:
                        continue
                    m = re.match(r'\[(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)\.\d+ ([+-]\d\d:\d\d)\]', line)
                    if m and datetime.datetime.fromisoformat(m.group(1) + m.group(2)).timestamp() < since - 1:
                        continue
                    hits.append(line.strip())
            except OSError:
                pass
    return hits


def shot(name):
    """The whole screen, kept out of <out dir>: a session's tab shows the peer's ID."""
    png = os.path.join(SHOTS, name + '.png')
    if WIN:
        ps = ("Add-Type -AssemblyName System.Windows.Forms,System.Drawing;"
              "$b=[System.Windows.Forms.SystemInformation]::VirtualScreen;"
              "$i=New-Object System.Drawing.Bitmap $b.Width,$b.Height;"
              "$g=[System.Drawing.Graphics]::FromImage($i);$g.CopyFromScreen($b.Left,$b.Top,0,0,$i.Size);"
              "$i.Save('%s')" % png)
        subprocess.run(['powershell', '-NoProfile', '-Command', ps], capture_output=True)
    else:
        subprocess.run(['screencapture', '-x', png], capture_output=True)


def session_in(peer, label):
    answer = ctl('session %s %s' % (peer, MYID))
    check(label, 'Received first video frame' in answer, answer)


def session_out(peer, label):
    host = ctl('hostid ' + peer)
    if not re.fullmatch(r'\d{6,12}', host):
        check(label, False, 'no host ID from the control channel')
        return
    since = time.time()
    p = start(['--connect', host, '--password', PW], 'connect-' + peer)
    ok = False
    for _ in range(90):
        time.sleep(1)
        if logged('Received first video frame', since):
            ok = True
            break
    how = sorted(set(re.sub(r'.*?\S+ used to establish', 'used to establish', l) for l in logged('used to establish', since)))
    check(label, ok, '; '.join(how) or 'no connection line logged')
    time.sleep(3)
    shot('to-' + peer)
    kill(p)


def phase(name, port, key, first, wait, peers_in, peers_out, expect):
    global MYID
    log('--- %s' % name)
    kill_all()
    configure(port, key, first)
    handle = sniff_start(port, name)
    start(['--server'], 'server-' + name)
    time.sleep(wait)
    MYID = get_id()
    check('%s: the host has an ID' % name, bool(MYID))
    for i, (peer, what) in enumerate(peers_in):
        if i and not WIN:
            # A macOS host on a runner serves one session a start.
            kill_all()
            start(['--server'], 'server-' + name)
            time.sleep(40)
        session_in(peer, '%s: session from %s to this host' % (name, what))
    for peer, what in peers_out:
        session_out(peer, '%s: session from this client to %s' % (name, what))
    time.sleep(15)
    kill_all()
    pcap = sniff_stop(handle)
    lines = []
    counts, leaks = report(pcap, [MYID.encode()] if MYID else [], port, anon=True, verbose=True, out=lines.append)
    with open(os.path.join(OUT, name.split(':')[0].replace(' ', '-') + '-udp.txt'), 'w') as f:
        f.write(scrub('\n'.join(lines)) + '\n')
    for line in lines:
        log('  ' + line)
        if line.startswith('ID in payload'):
            break
    up = {c: n for (pair, c), n in counts.items() if pair == 'client -> server'}
    down = {c: n for (pair, c), n in counts.items() if pair == 'server -> client'}
    expect(name, up, down, leaks)


def total(kinds, prefix):
    return sum(n for c, n in kinds.items() if c.startswith(prefix))


def expect_sealed(name, up, down, leaks):
    check('%s: a hello got its welcome' % name, up.get('SEALED hello', 0) >= 1 and down.get('SEALED welcome', 0) >= 1)
    check('%s: sealed data in both directions' % name,
          up.get('SEALED data->server', 0) >= 1 and down.get('SEALED data->client', 0) >= 1)
    # A controller asks the server which UDP port it is seen at (TestNatRequest) before a UDP
    # punch, in plaintext as on master: it names no device.
    plain = sorted(set(c for c in list(up) + list(down) if c.startswith('PLAIN') and 'test_nat' not in c))
    check('%s: nothing of the registration or the pushes in plaintext' % name, not plain, 'plaintext: %s' % plain)
    check('%s: the ID is in no datagram' % name, not leaks, 'in %s' % sorted(leaks))


def expect_fallback(name, up, down, leaks):
    check('%s: hellos went unanswered' % name, up.get('SEALED hello', 0) >= 2 and total(down, 'SEALED') == 0,
          '%d hellos, %d sealed answers' % (up.get('SEALED hello', 0), total(down, 'SEALED')))
    check('%s: registered in plaintext' % name,
          up.get('PLAIN register_peer', 0) >= 1 and down.get('PLAIN register_peer_response', 0) >= 1)
    check('%s: nothing but hellos went sealed' % name, total(up, 'SEALED') == up.get('SEALED hello', 0))


log('%s %s %s; python %s' % (platform.system(), platform.release(), platform.machine(), platform.python_version()))
log('control channel: %s' % ctl('note %s start' % platform.system()))
phase('new server: the PR hbbs', 41116, KEY_NEW, True, 50,
      [('lxn', 'a Linux PR build'), ('lxo', 'a Linux 1.5.5')],
      [('lxn', 'a Linux PR build'), ('lxo', 'a Linux 1.5.5')], expect_sealed)
phase('old server: rustdesk-server 1.1.16', 42116, KEY_OSS, False, 80,
      [('lxs', 'a Linux PR build')], [('lxs', 'a Linux PR build')], expect_fallback)
ctl('note %s done, %d failed' % (platform.system(), len(FAILS)))
log('%d checks failed%s' % (len(FAILS), ': ' + '; '.join(FAILS) if FAILS else ''))
sys.exit(1 if FAILS else 0)
