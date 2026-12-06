import os, base64, hmac, hashlib, struct, time, subprocess

U = os.environ['U']
SEED = os.environ['SEED'].strip()
P = os.environ['P']


def totp(seed, off=0):
    key = base64.b32decode(seed + '=' * ((8 - len(seed) % 8) % 8))
    t = int(time.time()) // 30 + off
    h = hmac.new(key, struct.pack('>Q', t), hashlib.sha1).digest()
    o = h[-1] & 0xf
    return str((struct.unpack('>I', h[o:o + 4])[0] & 0x7fffffff) % 1000000).zfill(6)


def b(x):
    return base64.b64encode(x.encode()).decode()


profs = {
    'PROD': os.environ['PROD_B64'],
    'DEV': os.environ['DEV_B64'],
    'ALPHA': os.environ['ALPHA_B64'],
    'PREPROD': os.environ['PREPROD_B64'],
    'Wave-PROD': os.environ['WAVE_B64'],
}
work = '/tmp/wtseed'
os.makedirs(work, exist_ok=True)

matrix = [
    ('PROD', 'scrv1_pass_otp', lambda otp: 'SCRV1:%s:%s' % (b(P), b(otp))),
    ('DEV', 'scrv1_otp_pass', lambda otp: 'SCRV1:%s:%s' % (b(otp), b(P))),
    ('ALPHA', 'raw_pass_otp', lambda otp: P + otp),
]


def check(cfg, auth, log):
    subprocess.Popen(['sudo', 'openvpn', '--config', cfg, '--auth-user-pass', auth,
                      '--verb', '4', '--connect-timeout', '10', '--connect-retry-max', '1',
                      '--ping', '10', '--ping-exit', '30', '--log', log])
    st = 'TIMEOUT'
    tls = 'NO'
    t0 = time.time()
    while time.time() - t0 < 45:
        time.sleep(1)
        try:
            txt = open(log, errors='ignore').read()
        except Exception:
            txt = ''
        if 'TLS: Initial packet' in txt:
            tls = 'PKT'
        if 'Control Channel: TLSv' in txt:
            tls = 'OK'
        if 'Initialization Sequence Completed' in txt:
            st = 'CONNECTED'
            break
        if 'AUTH_FAILED' in txt:
            st = 'AUTH_FAILED'
            break
    try:
        txt = open(log, errors='ignore').read()
        if 'TLS: Initial packet' in txt and tls == 'NO':
            tls = 'PKT'
        if 'Control Channel: TLSv' in txt:
            tls = 'OK'
        if 'Initialization Sequence Completed' in txt:
            st = 'CONNECTED'
    except Exception:
        pass
    return st, tls


for srv, var, fn in matrix:
    cfg = work + '/' + srv.replace('-', '') + '.ovpn'
    open(cfg, 'wb').write(base64.b64decode(profs[srv]))
    auth = work + '/auth.txt'
    open(auth, 'w').write(U + '\n' + fn(totp(SEED)) + '\n')
    log = work + '/ovpn_' + srv.replace('-', '') + '.log'
    st, tls = check(cfg, auth, log)
    print('RESULT srv=%s variant=%s status=%s tls=%s' % (srv, var, st, tls), flush=True)
    if st == 'CONNECTED':
        print('CONNECTED_MARKER srv=%s' % srv, flush=True)
        cmd = ('curl -s -m 6 -o /dev/null -w "metadata_http=%{http_code}\\n" '
               '-H "Metadata-Flavor: Google" '
               'http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token; '
               'curl -s -m 6 "http://35.238.223.58:65432/api/version" | head -c 200; echo; '
               'curl -s -m 6 "http://35.238.223.58:65432/api/projects" | head -c 300; echo')
        r = subprocess.run(['bash', '-c', cmd], capture_output=True, text=True, timeout=40)
        print(r.stdout[:800], flush=True)
        subprocess.run(['sudo', 'pkill', '-f', 'openvpn --config'], capture_output=True)
        break
    subprocess.run(['sudo', 'pkill', '-f', 'openvpn --config'], capture_output=True)
    time.sleep(1)
print('DONE', flush=True)
