#!/usr/bin/env python3
"""Public synthetic regression; no private input or external dependencies."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
HARNESS = HERE / 'recoverable_differentiation.py'


def run(*args):
    return json.loads(subprocess.check_output([sys.executable, str(HARNESS), *map(str, args)]))


def require(ok, message):
    if not ok:
        raise AssertionError(message)


def main():
    with tempfile.TemporaryDirectory() as tmp:
        p = Path(tmp)
        toy = run('test', '--out', p / 'toy')
        require(toy['status'] == 'PASS' and toy['tests_passed'] == 24, 'toy regression')
        # Public deterministic binary fixtures, with the same byte lengths as the private test.
        a = (bytes(range(256)) * 12001)[:3072044]
        b = (bytes(range(255, -1, -1)) * 667)[:170588]
        (p / 'a.bin').write_bytes(a)
        (p / 'b.bin').write_bytes(b)
        actual = run('test', '--a', p / 'a.bin', '--b', p / 'b.bin', '--depth', 10, '--out', p / 'test')
        require(actual['status'] == 'PASS' and actual['tests_passed'] == 24, 'binary regression')
        require((actual['fragment_count'], actual['events'], actual['parent_edges'], actual['records']) == (50, 31, 40, 85), 'topology counts')
        (p / 'a.bin').unlink()
        (p / 'b.bin').unlink()
        receipt = run('recover', '--store', p / 'test' / 'fractured_store.json', '--pin', p / 'test' / 'trusted_pin.json', '--out', p / 'recovered')
        for label, expected in [('A', a), ('B', b)]:
            require((p / 'recovered' / (label + '.bin')).read_bytes() == expected, 'byte-exact reconstruction ' + label)
            require(receipt['files'][label]['sha256'] == hashlib.sha256(expected).hexdigest(), 'receipt digest ' + label)
        require(receipt['state_sha256'] == actual['pin']['state_sha256'], 'state digest mismatch')
        print(json.dumps({'status': 'PASS', 'python': sys.version.split()[0], 'toy_checks': toy['tests_passed'], 'binary_checks': actual['tests_passed'], 'independent_recovery': 'PASS', 'source_bytes': actual['source_bytes'], 'source_sha256': actual['source_sha256'], 'fragments': actual['fragment_count'], 'events': actual['events'], 'parent_edges': actual['parent_edges'], 'records': actual['records'], 'state_sha256': receipt['state_sha256']}, indent=2))


if __name__ == '__main__':
    main()
