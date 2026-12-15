#!/usr/bin/env python3
"""Data-only two-coordinate fracture/recovery oracle. Python 3.10+; stdlib."""
import argparse
import base64
import copy
import hashlib
import json
import random
from pathlib import Path

SCHEMA = 'aeonimus.recoverable-differentiation.binary.v2'
CHUNK = 65536


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8')


def sha(data):
    return hashlib.sha256(data).hexdigest()


def need(condition, reason):
    if not condition:
        raise ValueError(reason)


def seal(**fields):
    return dict(fields, id=sha(canonical(fields)))


def payload(record):
    return base64.b64decode(record['data_b64'], validate=True)


def make_state(a, b, depth):
    need(type(depth) is int and 0 <= depth <= 100, 'depth outside supported domain')
    records = []
    coords = []
    for label, raw in [('A', a), ('B', b)]:
        chunks = []
        for offset in range(0, len(raw), CHUNK):
            part = raw[offset:offset + CHUNK]
            r = seal(kind='FRAGMENT', coordinate=label, offset=offset,
                     byte_length=len(part), payload_sha256=sha(part),
                     data_b64=base64.b64encode(part).decode('ascii'))
            chunks.append(r['id']); records.append(r)
        c = seal(kind='COORDINATE', label=label, byte_length=len(raw),
                 payload_sha256=sha(raw), fragments=chunks)
        coords.append(c['id']); records.append(c)
    ab = seal(kind='RELATION', topology='A_TO_B', tail=coords[0], head=coords[1])
    ba = seal(kind='RELATION', topology='B_TO_A', tail=coords[1], head=coords[0])
    relations = [ab['id'], ba['id']]; records.extend([ab, ba])
    root = seal(kind='EVENT', level=0, role='SOURCE', parents=[],
                coordinates=coords, relations=relations)
    records.append(root); previous = root['id']
    for level in range(1, depth + 1):
        m = seal(kind='EVENT', level=level, role='MATCH', parents=[previous],
                 coordinates=coords, relations=[ab['id']])
        b = seal(kind='EVENT', level=level, role='BREAK', parents=[previous],
                 coordinates=list(reversed(coords)), relations=[ba['id']])
        f = seal(kind='EVENT', level=level, role='FLARE', parents=[m['id'], b['id']],
                 coordinates=coords, relations=relations)
        records.extend([m, b, f]); previous = f['id']
    return {'schema':SCHEMA, 'depth':depth, 'head':previous,
            'records':sorted(records, key=lambda r:r['id'])}


def pin_state(state):
    return {'schema':SCHEMA, 'state_sha256':sha(canonical(state)),
            'depth':state['depth'], 'head':state['head']}


def fracture(state, seed=412):
    result = copy.deepcopy(state)
    random.Random(seed).shuffle(result['records'])
    return result


def reconstruct(store, trusted_pin):
    """Does not call make_state, access original files, or treat hashes as payloads."""
    need(store['schema'] == trusted_pin['schema'] == SCHEMA, 'schema mismatch')
    depth = store['depth']
    need(type(depth) is int and 0 <= depth <= 100 and depth == trusted_pin['depth'], 'depth mismatch')
    need(store['head'] == trusted_pin['head'], 'head mismatch')
    byid = {}; kinds = {'FRAGMENT': [], 'COORDINATE': [], 'RELATION': [], 'EVENT': []}
    for r in store['records']:
        rid = r['id']
        need(rid == sha(canonical({k:v for k,v in r.items() if k != 'id'})), 'record digest mismatch')
        need(rid not in byid and r['kind'] in kinds, 'duplicate or unknown record')
        byid[rid] = r; kinds[r['kind']].append(r)
    cs = {r['label']:r for r in kinds['COORDINATE']}
    need(len(kinds['COORDINATE']) == 2 and set(cs) == {'A','B'}, 'coordinate differentiation lost')
    coords = [cs['A']['id'], cs['B']['id']]
    files = {}; used = set()
    for label in ('A','B'):
        c = cs[label]; parts = []; offset = 0
        for rid in c['fragments']:
            need(rid in byid and rid not in used, 'missing or duplicate fragment')
            f = byid[rid]; data = payload(f)
            need(f['kind'] == 'FRAGMENT' and f['coordinate'] == label and f['offset'] == offset,
                 'fragment coordinate or order mismatch')
            need(0 < len(data) <= CHUNK and len(data) == f['byte_length'] and sha(data) == f['payload_sha256'],
                 'fragment bytes mismatch')
            parts.append(data); offset += len(data); used.add(rid)
        raw = b''.join(parts)
        need(len(raw) == c['byte_length'] and sha(raw) == c['payload_sha256'], 'file reconstruction mismatch')
        files[label] = raw
    need(used == {r['id'] for r in kinds['FRAGMENT']}, 'unreferenced fragment')
    rs = {r['topology']:r for r in kinds['RELATION']}
    need(len(kinds['RELATION']) == 2 and set(rs) == {'A_TO_B','B_TO_A'}, 'direction lost')
    for key, tail, head in [('A_TO_B',coords[0],coords[1]),('B_TO_A',coords[1],coords[0])]:
        need((rs[key]['tail'],rs[key]['head']) == (tail,head), 'direction or endpoints changed')
    rels = [rs['A_TO_B']['id'],rs['B_TO_A']['id']]
    events = {(r['level'],r['role']):r for r in kinds['EVENT']}
    expected = {(0,'SOURCE')} | {(i,role) for i in range(1,depth+1) for role in ('MATCH','BREAK','FLARE')}
    need(set(events) == expected and len(kinds['EVENT']) == len(expected), 'event history lost')
    root = events[0,'SOURCE']
    need(root['parents'] == [] and root['coordinates'] == coords and root['relations'] == rels, 'genesis mismatch')
    previous = root['id']
    for level in range(1,depth+1):
        m,b,f = [events[level,role] for role in ('MATCH','BREAK','FLARE')]
        need(m['parents'] == b['parents'] == [previous] and f['parents'] == [m['id'],b['id']], 'ancestry mismatch')
        need(m['coordinates'] == coords and b['coordinates'] == coords[::-1] and f['coordinates'] == coords,
             'coordinate order mismatch')
        need(m['relations'] == rels[:1] and b['relations'] == rels[1:] and f['relations'] == rels,
             'branch distinction lost')
        previous = f['id']
    need(previous == store['head'], 'terminal event mismatch')
    result = {'schema':SCHEMA,'depth':depth,'head':previous,
              'records':sorted(byid.values(),key=lambda r:r['id'])}
    need(sha(canonical(result)) == trusted_pin['state_sha256'], 'trusted state digest mismatch')
    return result, files


def recoverable_differentiation_test(original, fractured, expected_files):
    try:
        restored, files = reconstruct(fractured, pin_state(original))
        return canonical(restored) == canonical(original) and files == expected_files
    except (ValueError, KeyError, TypeError):
        return False


def dump(path, value):
    path.write_bytes(canonical(value) + b'\n')


def rejected(store, pin):
    try:
        reconstruct(store, pin)
    except (ValueError, KeyError, TypeError):
        return True
    return False


def test(a,b,depth,out):
    tests=[]
    def check(name, condition):
        need(condition, name); tests.append({'test':name,'status':'PASS'})
    original=make_state(a,b,depth); pin=pin_state(original); store=fracture(original)
    for k in range(depth+1):
        s=make_state(a,b,k)
        check(f'level {k}: exact state and binary reconstruction',recoverable_differentiation_test(s,fracture(s,412+k),{'A':a,'B':b}))
    restored, files=reconstruct(store,pin)
    check('distinct directed topologies retained', len([r for r in restored['records'] if r['kind']=='RELATION'])==2)
    check('five further shuffles reconstruct exactly',all(recoverable_differentiation_test(original,fracture(original,i),{'A':a,'B':b}) for i in range(5)))
    # Equal payloads still identify two different coordinates and opposite edges.
    equal=make_state(b'\x00\xffsame\x00',b'\x00\xffsame\x00',2); ep=pin_state(equal)
    es, ef=reconstruct(fracture(equal),ep)
    co=[r for r in es['records'] if r['kind']=='COORDINATE']
    check('same binary bytes: equal payload digest, distinct coordinate IDs', ef['A']==ef['B'] and len({r['payload_sha256'] for r in co})==1 and len({r['id'] for r in co})==2)
    check('same-byte histories retain both directional relations',len([r for r in es['records'] if r['kind']=='RELATION'])==2)
    for label, pred in [('deleted fragment',lambda r:r['kind']=='FRAGMENT'),('deleted coordinate',lambda r:r['kind']=='COORDINATE'),('deleted reverse topology',lambda r:r.get('topology')=='B_TO_A'),('deleted MATCH event',lambda r:r.get('role')=='MATCH'),('deleted BREAK event',lambda r:r.get('role')=='BREAK')]:
        bad=copy.deepcopy(equal); idx=next(i for i,r in enumerate(bad['records']) if pred(r)); bad['records'].pop(idx)
        check(label+' rejected',rejected(bad,ep))
    bad=copy.deepcopy(store); f=next(r for r in bad['records'] if r['kind']=='FRAGMENT'); data=bytearray(payload(f)); data[0]^=1;f['data_b64']=base64.b64encode(data).decode('ascii')
    check('actual raw byte mutation rejected',rejected(bad,pin))
    bad=copy.deepcopy(equal); r=next(r for r in bad['records'] if r.get('topology')=='B_TO_A');r['tail'],r['head']=r['head'],r['tail']; r['id']=sha(canonical({k:v for k,v in r.items() if k!='id'}))
    # Even a newly computed state digest does not make the direction semantically valid.
    bad['records'].sort(key=lambda r:r['id']); check('rehashed reverse direction rejected even with recomputed state pin',rejected(bad,pin_state(bad)))
    bad=copy.deepcopy(equal);bad['records'].append(copy.deepcopy(bad['records'][0]));check('duplicate record rejected',rejected(bad,ep))
    wrong=dict(pin,state_sha256='0'*64);check('wrong external state pin rejected',rejected(store,wrong))
    out.mkdir(parents=True,exist_ok=False);dump(out/'fractured_store.json',store);dump(out/'trusted_pin.json',pin)
    summary={'status':'PASS','depth':depth,'tests_passed':len(tests),'tests':tests,
             'source_bytes':{k:len(v) for k,v in files.items()},'source_sha256':{k:sha(v) for k,v in files.items()},
             'fragment_count':sum(r['kind']=='FRAGMENT' for r in restored['records']),
             'records':len(restored['records']),'events':1+3*depth,'parent_edges':4*depth,
             'relations':[{'topology':r['topology'],'id':r['id'],'tail':r['tail'],'head':r['head']} for r in restored['records'] if r['kind']=='RELATION'],
             'pin':pin}
    dump(out/'summary.json',summary);print(json.dumps(summary,indent=2))


def main():
    p=argparse.ArgumentParser(description=__doc__); s=p.add_subparsers(dest='mode',required=True)
    t=s.add_parser('test');t.add_argument('--a',type=Path);t.add_argument('--b',type=Path);t.add_argument('--depth',type=int,default=10);t.add_argument('--out',type=Path,required=True)
    r=s.add_parser('recover');r.add_argument('--store',type=Path,required=True);r.add_argument('--pin',type=Path,required=True);r.add_argument('--out',type=Path,required=True)
    args=p.parse_args()
    if args.mode=='test':
        if bool(args.a)!=bool(args.b):p.error('provide both --a and --b, or neither for binary toy fixture')
        a=args.a.read_bytes() if args.a else bytes(range(256))*3
        b=args.b.read_bytes() if args.b else b'\x00\xff\x80toy\r\n\x00'
        need(bool(a) and bool(b),'test fixture requires nonempty files')
        test(a,b,args.depth,args.out)
    else:
        state,files=reconstruct(json.loads(args.store.read_bytes()),json.loads(args.pin.read_bytes()))
        args.out.mkdir(parents=True,exist_ok=False)
        for k,v in files.items():(args.out/(k+'.bin')).write_bytes(v)
        dump(args.out/'state.json',state)
        receipt={'status':'PASS','state_sha256':sha(canonical(state)), 'files':{k:{'bytes':len(v),'sha256':sha(v)} for k,v in files.items()}}
        dump(args.out/'receipt.json',receipt);print(json.dumps(receipt,indent=2))

if __name__=='__main__':main()
