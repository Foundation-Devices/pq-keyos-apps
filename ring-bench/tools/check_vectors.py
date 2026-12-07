"""Independent verifier for Ring Bench's experimental encoding. Python standard library only."""
import argparse
import hashlib
import itertools
from pathlib import Path
import struct

SEED = bytes([0x42]) * 16
SK = bytes([0x71]) * 16
PROFILES = {
    3429: (1019, 6, 12, 43141, [10, 9, 9, 9], 4, 2, 225, "1be090648be3b52f3b702e908c86a2e6"),
    2561: (16381, 4, 8, 707843, [11, 11, 11], 6, 0, 985, "79f61d324ca0ae6f5e828ae8143818ef"),
}
MID = hashlib.sha256(SEED + bytes(48))
BGS_MID = hashlib.sha256(bytes([0x43])*16 + bytes(48))
BGS_ROOT = bytes.fromhex("e0ee7856619cc10e9cfc6dd3112fdcbf")

def hash_at(role, level, tree, node, chain, step, data, mid=MID):
    h = mid.copy()
    h.update(struct.pack(">BBQIII", role, level, tree, node, chain, step) + data)
    return h.digest()[:16]

def advance(role, layer, tree, node, chain, start, end, value, mid=MID):
    for i in range(start, end):
        value = hash_at(role, layer, tree, node, chain, i, value, mid)
    return value

def climb(role, level, tree, index, proof, value, mid=MID):
    for height, sibling in enumerate(proof):
        data = sibling + value if index & 1 else value + sibling
        index //= 2
        value = hash_at(role, level, tree, index, height, 0, data, mid)
    return value

def public_root(size, mid=MID):
    """Generate the top XMSS root from the benchmark key without calling the signer."""
    _, _, _, _, hs, b, zeros, _, _ = PROFILES[size]
    count = (128 + b - 1) // b - zeros
    level = len(hs) - 1
    leaves = []
    for leaf in range(1 << hs[-1]):
        ends = []
        for i in range(count):
            secret = hash_at(7, level, 0, leaf, i, 0, SK, mid)
            ends.append(advance(8, level, 0, leaf, i, 0, (1 << b)-1, secret, mid))
        leaves.append(hash_at(9, level, 0, leaf, 0, 0, b"".join(ends), mid))
    for height in range(hs[-1]):
        leaves = [hash_at(11, level, 0, i//2, height, 0, leaves[i]+leaves[i+1], mid)
                  for i in range(0, len(leaves), 2)]
    return leaves[0]

def verify(sig, message, expected):
    if len(sig)==3605:
        return verify_bgs(sig, message, expected)
    if len(sig) not in PROFILES or sig[0] != 1:
        return False
    m, c, total, tries, heights, b, zeros, target, _ = PROFILES[len(sig)]
    digest = hashlib.sha256(b"\x80"+sig[1:17]+message+sig[17:21]).digest()
    if int.from_bytes(digest[:4], "big") >= (1 << 32)//tries:
        return False
    key = int.from_bytes(digest[4:12], "big") % (1 << sum(heights))
    bits = int.from_bytes(digest[12:20], "big")
    def words():
        for n in itertools.count():
            block = hashlib.sha256(b"\x81"+digest+n.to_bytes(4, "big")).digest()
            yield from struct.unpack(">16H", block)
    stream = words()
    def draw(n):
        return next(x % n for x in stream if x < 65536//n*n)
    route = [draw(m)]
    siblings = []
    for i in range(44):
        left = route[-1]
        right = (left + pow(2, -i, m)) % m
        reverse = bits >> i & 1
        route.append((left, right)[reverse])
        siblings.append((right, left)[reverse])
    codes = [x for x in itertools.product(range(c+1), repeat=5) if sum(x)==total]
    depths = sum((codes[draw(len(codes))] for _ in range(9)), ())
    pos = 21
    def take(n=16):
        nonlocal pos
        v = sig[pos:pos+n]
        pos += n
        return v
    path = [take() for _ in range((m-1).bit_length())]
    openings = [take() for _ in range(45)]
    cur = advance(2, 44, key, route[-1], 0, c-depths[-1], c, openings[-1])
    cur = hash_at(3, 44, key, route[-1], 0, 0, cur)
    for i in reversed(range(44)):
        current = advance(4, i+1, key, route[i+1], 0, 0, c, cur)
        sibling = advance(4, i+1, key, siblings[i], 0, c-depths[i], c, openings[i])
        pair = sibling+current if bits >> i & 1 else current+sibling
        cur = hash_at(5, i, key, route[i], 0, 0, pair)
    cur = climb(6, 0, key, route[0], path, cur)
    return verify_ht(heights, b, zeros, target, key, cur, take, MID) == expected and pos == len(sig)

def verify_ht(heights, b, zeros, target, key, cur, take, mid):
    for level, height in enumerate(heights):
        idx = key % (1 << height)
        key >>= height
        wd = hash_at(10, level, key, idx, 0, int.from_bytes(take(4),"big"), cur, mid)
        bitstring = "".join(f"{n:08b}" for n in wd)
        digits = [int(bitstring[i:i+b].ljust(b, "0"),2) for i in range(0,128,b)]
        if any(digits[:zeros]) or sum(digits)!=target:
            return False
        ends = [advance(8, level, key, idx, i, start, (1 << b)-1, take(), mid)
                for i, start in enumerate(digits[zeros:])]
        cur = hash_at(9, level, key, idx, 0, 0, b"".join(ends), mid)
        cur = climb(11, level, key, idx, [take() for _ in range(height)], cur, mid)
    return cur

def verify_bgs(sig, message, expected):
    if sig[0] != 2 or len(sig) != 3605:
        return False
    caps = (2, 4, 4, 5, 4, 4)
    digest = hashlib.sha256(bytes([0x91]) + sig[1:17] + message).digest()
    prefix = bytes([0x92]) + digest + sig[17:21]
    blocks = [hashlib.sha256(prefix + i.to_bytes(4,"big")).digest()[:16] for i in range(2)]
    bits = "".join(f"{v:08b}" for v in b"".join(blocks))
    if int(bits[:32],2) >= 141312:
        return False
    key = int(bits[32:69],2)
    bucket = int(bits[69],2)
    first = int(bits[70:75],2)
    leaves = [int(bits[j:j+5],2) for j in range(75,125,5)]
    rank = int(bits[125:227],2)
    words = [v for v in itertools.product(*(range(c+1) for c in caps)) if sum(v)==10]
    if rank >= len(words)**10:
        return False
    depths = []
    for _ in range(10):
        rank, idx = divmod(rank, len(words))
        depths.append(words[idx])
    pos = 21
    def take(n=16):
        nonlocal pos
        v = sig[pos:pos+n]
        pos += n
        return v
    path = [take() for _ in range(6)]
    openings = [[take() for _ in range(6)] for _ in range(10)]
    cur = bytes(16)
    owners = [first] + leaves[:-1]
    for layer in reversed(range(10)):
        j = leaves[layer]
        owner = bucket*32 + owners[layer]
        e = depths[layer]
        guards = advance(21, layer, key,owner,j,caps[5]-e[5],caps[5],openings[layer][5],BGS_MID)
        cur = hash_at(22, layer, key,owner,j,0,guards+cur,BGS_MID)
        idx = 32+j
        for d in reversed(range(5)):
            current = advance(23, layer, key,owner,idx,0,caps[d],cur,BGS_MID)
            other = advance(23, layer, key,owner,idx^1,caps[d]-e[d],caps[d],openings[layer][d],BGS_MID)
            children = other+current if idx%2 else current+other
            idx //= 2
            cur = hash_at(24, layer, key,owner,idx,0,children,BGS_MID)
    cur = climb(25,0,key,bucket*32+first,path,cur,BGS_MID)
    return verify_ht([10,9,9,9],4,2,225,key,cur,take,BGS_MID)==expected and pos==len(sig)

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    for size in [*PROFILES, 3605]:
        pk = public_root(3429, BGS_MID) if size==3605 else public_root(size)
        assert pk == (BGS_ROOT if size==3605 else bytes.fromhex(PROFILES[size][-1]))
        for sample in range(3):
            msg = hashlib.sha256(bytes([sample])).digest()
            sig = (args.directory / f"{size}-{sample}.bin").read_bytes()
            assert verify(sig, msg, pk)
            assert not verify(sig, bytes(32), pk)
            for offset in (0, 18, 21, 180, 1079, 1300, -1):
                bad = bytearray(sig)
                bad[offset] ^= 1
                assert not verify(bytes(bad), msg, pk)
        print(f"{size} bytes: independent root and three signatures verified; edits rejected")
