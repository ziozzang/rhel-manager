"""Sort the complete input by package name and EVR with the image's librpm."""
import functools
import rpm
import sys


def compare(a, b):
    if a[0] != b[0]:
        return (a[0] > b[0]) - (a[0] < b[0])
    return rpm.labelCompare(tuple(a[1:]), tuple(b[1:]))


rows = [line.rstrip("\n").split("|") for line in sys.stdin]
for row in sorted(rows, key=functools.cmp_to_key(compare)):
    print("|".join(row))
