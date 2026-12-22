#!/usr/bin/env python3
# The breach check on the G0 (15 Dec 2026, g0/src/hchk.h): against Python's SHA-1 and the ESP32's
# packing of a Have I Been Pwned suffix (18 bytes, src/pk_records.cpp rk_health_bucket).
import hashlib, os, random, subprocess, sys, tempfile
here = os.path.dirname(os.path.abspath(__file__))
d = tempfile.mkdtemp(); exe = os.path.join(d, 'hchk')
subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Wno-unused-function', '-fsanitize=address,undefined', '-I', os.path.join(here, '..', 'src'),
                os.path.join(here, 'host_hchk.c'), os.path.join(here, '..', 'src', 'totp.c'), '-o', exe], check=True)
p = subprocess.Popen([exe], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
def ask(s): p.stdin.write(s + '\n'); p.stdin.flush(); return p.stdout.readline().split()
fails = 0
def check(c, m):
    global fails; print(('  ok   ' if c else '  FAIL ') + m); fails += 0 if c else 1
def sha(pw): return hashlib.sha1(pw.encode()).digest()
def pack(h):   # the 35 hex digits after the prefix, as the phone packs them
    s = h.hex().upper()[5:] + '0'; return bytes.fromhex(s)
def strength(pw):
    n = len(pw); lo = any('a' <= c <= 'z' for c in pw); up = any('A' <= c <= 'Z' for c in pw); di = any(c.isdigit() and c.isascii() for c in pw)
    sy = any(not (('a' <= c <= 'z') or ('A' <= c <= 'Z') or ('0' <= c <= '9')) for c in pw); cls = lo + up + di + sy
    if n < 10 or cls < 2: return 1
    if n >= 20 or (n >= 16 and cls >= 3) or (n >= 14 and cls == 4): return 3
    return 2
rnd = random.Random(7)
def junk(n): return [bytes(rnd.getrandbits(8) for _ in range(17)) + bytes([rnd.getrandbits(4) << 4]) for _ in range(n)]
def bucket(parts, prefix):
    out = None
    for i, part in enumerate(parts):
        out = ask('M %d %s %s' % (1 if i == len(parts) - 1 else 0, prefix, ' '.join(x.hex() for x in part)))
        if i < len(parts) - 1 and out != ['0']: check(False, 'a part got an answer of its own: ' + ' '.join(out))
    return out
pw = ['password', 'Tr0ub4dor&3', 'correct horse battery staple', 'Xk9#mP2$vL8@qR4!nT6w']
pw = [w.replace(' ', '_') for w in pw]
outs = [ask('P %d %s' % (i, w)) for i, w in enumerate(pw)]
check(all(o[1] == sha(w).hex()[:5] + '0' for o, w in zip(outs, pw)), 'the prefix is the first 20 bits of SHA-1, the rest of byte 2 zero (nothing more leaves)')
check(all(int(o[3]) == strength(w) for o, w in zip(outs, pw)), 'the strength is the ESP32\'s own rule: ' + ' '.join(o[3] for o in outs))
check(all(o[2] == str(0xFFFF) for o in outs), 'no two share a password: no slot named')
o = ask('P 9 %s' % pw[0]); check(o[2] == '0', 'a reused password names the other slot (9 shares slot 0\'s)')
h0 = sha(pw[0]); pre0 = h0.hex()[:5] + '0'
parts = [junk(60) + [pack(h0)], junk(60)]
r = bucket(parts, pre0)
check(r[0] == '2' and sorted(r[1:]) == ['0:1', '9:1'], 'a breached password: both slots with it are told, after the last part only: ' + ' '.join(r))
r = bucket([junk(150)], pre0)
check(r == ['0'], 'the same slots again with no new HASH: no answer (one bucket per counted open)')
ask('P 0 %s' % pw[0]); r = bucket([junk(150)], pre0)
check(r == ['1', '0:0'], 'HASH again, a bucket without it: not breached')
h3 = sha(pw[3]); ask('P 3 %s' % pw[3]); r = bucket([junk(40) + [pack(h3)]], h3.hex()[:5] + '0')
check(r == ['-1'], 'a bucket of 41 in all: no verdict (under 100)')
r = bucket([junk(150) + [pack(h3)]], h3.hex()[:5] + '0')
check(r == ['0'], 'and that refusal disarmed it: a big bucket straight after gets no verdict either')
ask('P 3 %s' % pw[3]); near = bytearray(pack(h3)); near[16] ^= 1
r = bucket([junk(150) + [bytes(near)]], h3.hex()[:5] + '0')
check(r == ['1', '3:0'], 'a suffix one bit off is not a match')
ask('P 1 %s' % pw[1]); h1 = sha(pw[1])
other = (int(h1.hex()[:5], 16) ^ 1); bucket([junk(150) + [pack(h1)]], '%05x0' % other)
r = bucket([junk(150)], h1.hex()[:5] + '0')
check(r == ['1', '1:0'], 'a bucket for another prefix says nothing about this slot')
ask('W'); r = bucket([junk(150)], pre0)
check(r == ['0'], 'after the wipe (lock) nothing is kept')
ask('P 2 %s' % pw[2]); h2 = sha(pw[2]); parts = [junk(28) for _ in range(30)]; parts[17].append(pack(h2))
r = bucket(parts, h2.hex()[:5] + '0')
check(r == ['1', '2:1'], 'a bucket of 840 in 30 parts of 28, the hit in part 18: breached')
ask('W'); h0 = sha(pw[0]); pre0 = h0.hex()[:5] + '0'
ask('P 0 %s' % pw[0])
ask('M 0 %s %s' % (pre0, ' '.join(x.hex() for x in junk(60) + [pack(h0)])))   # part one, with the hit
ask('P 9 %s' % pw[0])                                                           # slot 9 armed now, part-way
r = ask('M 1 %s %s' % (pre0, ' '.join(x.hex() for x in junk(60))))
check(r == ['1', '0:1'], 'a slot armed part-way through its bucket gets no verdict from it (it missed the hit): ' + ' '.join(r))
r = bucket([junk(60) + [pack(h0)], junk(60)], pre0)
check(r == ['1', '9:1'], 'and the next whole bucket gives it one')
# v32 (issue #142): the first 5 bytes of each suffix
def short(parts, prefix):
    out = None
    for i, part in enumerate(parts): out = ask('S %d %s %s' % (1 if i == len(parts) - 1 else 0, prefix, ' '.join(x.hex() for x in part)))
    return out
ask('W'); ask('P 0 %s' % pw[0]); r = short([junk(101), junk(50) + [pack(h0)] + junk(50), junk(30)], pre0)
check(r == ['1', '0:1'], 'short: a hit in the middle part is told after the last')
ask('P 0 %s' % pw[0]); r = short([junk(101) for _ in range(20)], pre0)
check(r == ['1', '0:0'], 'short: 2,020 others, not breached')
ask('P 0 %s' % pw[0]); near = bytearray(pack(h0)); near[4] ^= 1; r = short([junk(150) + [bytes(near)]], pre0)
check(r == ['1', '0:0'], 'short: a difference in byte 5 is not a match')
ask('P 0 %s' % pw[0]); r = short([junk(40) + [pack(h0)]], pre0)
check(r == ['-1'], 'short: a bucket under 100 still gets no verdict')
miss = 0
for i in range(300):
    w = 'pw%d_%d' % (i, rnd.getrandbits(40)); h = sha(w); ask('P 5 %s' % w); b = junk(120); b.insert(rnd.randrange(120), pack(h))
    if short([b[:101], b[101:]], h.hex()[:5] + '0') != ['1', '5:1']: miss += 1
check(miss == 0, 'short: 300 leaked passwords, none missed')
p.stdin.close(); p.wait()
print('HCHK %s' % ('PASSED' if not fails else '%d FAILED' % fails)); sys.exit(1 if fails else 0)
