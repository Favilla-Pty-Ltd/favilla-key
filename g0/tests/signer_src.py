#!/usr/bin/env python3
"""The signer's main source as one text: src/main.c with its src/signer/*.inc parts put back in place.
The host tests cut functions out of it and run them. As a command: prints it (run from g0/)."""
import os, re, sys

G0 = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')

def read():
    src = os.path.join(G0, 'src')
    def part(m):
        t = open(os.path.join(src, m.group(1)), encoding='utf-8').read()
        return t[t.index('*/\n\n') + 4:]          # without the part's own heading
    t = open(os.path.join(src, 'main.c'), encoding='utf-8').read()
    return re.sub(r'#include "(signer/\w+\.inc)"\n', part, t)

if __name__ == '__main__':
    sys.stdout.write(read())
