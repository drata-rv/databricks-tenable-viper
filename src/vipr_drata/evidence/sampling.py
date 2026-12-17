import hashlib

MASK = 2 ** 64


def rank(seed, assertion_id, item_id):
    return hashlib.sha256(("%s|%s|%s" % (seed, assertion_id, item_id)).encode("utf-8")).hexdigest()


def checksum(ids):
    # order independent: an auditor re-deriving the population gets the same value
    total = 0
    for item_id in ids:
        total = (total + int(hashlib.sha256(str(item_id).encode("utf-8")).hexdigest()[:16], 16)) % MASK
    return "%016x" % total


def quotas(sizes, n):
    # one slot at a time, strata in order, so no stratum starves another
    quota = {s: 0 for s in sizes}
    left = min(n, sum(sizes.values()))
    while left:
        for s in sizes:
            if left and quota[s] < sizes[s]:
                quota[s] += 1
                left -= 1
    return quota


def stratified(pool, n, seed, assertion_id, key, stratum, order=str):
    if n <= 0 or not pool:
        return []
    groups = {}
    for item in pool:
        groups.setdefault(stratum(item), []).append(item)
    names = sorted(groups, key=order)
    for g in groups.values():
        g.sort(key=lambda item: rank(seed, assertion_id, key(item)))
    quota = quotas({s: len(groups[s]) for s in names}, n)
    chosen = [item for s in names for item in groups[s][:quota[s]]]
    return sorted(chosen, key=lambda item: rank(seed, assertion_id, key(item)))
