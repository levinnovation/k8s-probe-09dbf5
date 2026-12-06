import os, base64, hmac, hashlib, struct, time, subprocess, re

U = os.environ['U']
SEED = os.environ['SEED'].strip()
P = os.environ['P']
W = '/tmp/wtseed'
os.makedirs(W, exist_ok=True)


def totp(seed, off=0):
    key = base64.b32decode(seed + '=' * ((8 - len(seed) % 8) % 8))
    t = int(time.time()) // 30 + off
    h = hmac.new(key, struct.pack('>Q', t), hashlib.sha1).digest()
    o = h[-1] & 0xf
    return str((struct.unpack('>I', h[o:o + 4])[0] & 0x7fffffff) % 1000000).zfill(6)


def b(x):
    return base64.b64encode(x.encode()).decode()


def sh(c, t=15):
    try:
        return subprocess.run(c, shell=True, capture_output=True, text=True, timeout=t)
    except Exception as e:
        class R:
            pass
        r = R(); r.returncode = -1; r.stdout = ''; r.stderr = str(e)[:120]
        return r


profs = {
    'PROD': os.environ['PROD_B64'],
    'DEV': os.environ['DEV_B64'],
    'ALPHA': os.environ['ALPHA_B64'],
    'PREPROD': os.environ['PREPROD_B64'],
    'Wave-PROD': os.environ['WAVE_B64'],
}

havetun = os.path.exists('/dev/net/tun')
devopt = '--dev tun' if havetun else '--dev null'
print('DEVOPT', devopt, flush=True)

matrix = [
    ('PROD', 'scrv1_pass_otp', lambda otp: 'SCRV1:%s:%s' % (b(P), b(otp))),
    ('DEV', 'scrv1_otp_pass', lambda otp: 'SCRV1:%s:%s' % (b(otp), b(P))),
    ('ALPHA', 'raw_pass_otp', lambda otp: P + otp),
]


def classify(t):
    if 'Initialization Sequence Completed' in t:
        return 'CONNECTED'
    m = re.search(r'AUTH_FAILED,CRV1:[^\n]*', t)
    if m:
        return 'OTP_CHALLENGE'
    if 'AUTH_FAILED' in t:
        return 'AUTH_FAILED'
    if re.search(r'VERIFY ERROR|TLS Error|TLS handshake failed|TLS key negotiation failed|TLS Authentication Error', t):
        return 'TLS_FAIL'
    if 'Cannot open TUN/TAP' in t:
        return 'TUN_FAIL'
    if 'Server poll timeout' in t or 'Inactivity timeout' in t:
        return 'NO_REPLY'
    return 'TIMEOUT'


def internal():
    print('INTRA begin', flush=True)
    o = sh("ip -br addr; ip route | head -20")
    print('INTRA_ROUTE', ' | '.join(o.stdout.splitlines())[:300], flush=True)
    r = sh("curl -s -m 6 -o /dev/null -w 'metadata_http=%{http_code}' -H 'Metadata-Flavor: Google' http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token")
    print('META', r.stdout[-40:], flush=True)
    for path in ['/api/version', '/api/projects']:
        r = sh("curl -s -m 8 -w ' HTTP:%{http_code}' http://35.238.223.58:65432" + path)
        print('DIGDAG', path, (r.stdout + r.stderr).strip()[:240].replace('\n', ' '), flush=True)
    print('INTRA end', flush=True)


for srv, var, fn in matrix:
    cfg = W + '/' + srv.replace('-', '') + '.ovpn'
    open(cfg, 'wb').write(base64.b64decode(profs[srv]))
    auth = W + '/auth.txt'
    open(auth, 'w').write(U + '\n' + fn(totp(SEED)) + '\n')
    os.chmod(auth, 0o600)
    log = W + '/log_' + srv.replace('-', '') + '.txt'
    cmd = ("sudo timeout -s TERM 22 openvpn --config %s --auth-user-pass %s "
           "--auth-retry none --connect-timeout 6 --connect-retry-max 1 --verb 4 --route-nopull %s") % (cfg, auth, devopt)
    t0 = time.time()
    state = None
    with open(log, 'w') as lf:
        subprocess.Popen(cmd, shell=True, stdout=lf, stderr=subprocess.STDOUT)
        while time.time() - t0 < 24:
            time.sleep(0.4)
            try:
                t = open(log, errors='ignore').read()
            except Exception:
                t = ''
            if 'Initialization Sequence Completed' in t:
                state = 'CONNECTED'
                break
            if ('AUTH_FAILED' in t) or ('Options error' in t) or ('Cannot open TUN/TAP' in t) or ('Exiting due to fatal error' in t):
                time.sleep(0.4)
                state = classify(t)
                break
    t = open(log, errors='ignore').read() if os.path.exists(log) else ''
    if state is None:
        state = classify(t)
    wall = time.time() - t0
    tls = 'YES' if 'Control Channel: TLS' in t else ('PKT' if 'TLS: Initial packet' in t else 'NO')
    print('RESULT srv=%s variant=%s state=%s tls=%s wall=%.1f' % (srv, var, state, tls, wall), flush=True)
    if state != 'CONNECTED':
        lines = [l for l in t.splitlines() if re.search(r'TLS|AUTH|ERROR|Options error|timed out|Cannot open|Exiting', l)][-4:]
        for l in lines:
            print('   DIAG', l[:180], flush=True)
        sh('sudo pkill -f "openvpn --config"', 6)
        time.sleep(1)
    else:
        print('CONNECTED_MARKER srv=%s' % srv, flush=True)
        internal()
        sh('sudo pkill -f "openvpn --config"', 6)
        break
print('DONE', flush=True)
