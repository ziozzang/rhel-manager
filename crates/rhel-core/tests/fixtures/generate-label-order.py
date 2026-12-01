"""Generate label-order.tsv with UBI 9 librpmio (rpmverParse and rpmverCmp)."""
import ctypes
import itertools

lib = ctypes.CDLL("librpmio.so.9")
lib.rpmverParse.argtypes = [ctypes.c_char_p]
lib.rpmverParse.restype = ctypes.c_void_p
lib.rpmverCmp.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
lib.rpmverCmp.restype = ctypes.c_int
lib.rpmverFree.argtypes = [ctypes.c_void_p]
lib.rpmverFree.restype = ctypes.c_void_p
labels = ["1", "1-", "1-~", "1-^", "1-1", "~", "0:", "-1", "0:1",
          "00:1", "1:1", "4294967295:1"]
handles = {s: lib.rpmverParse(s.encode()) for s in labels}
assert all(handles.values())
for a, b in itertools.product(labels, repeat=2):
    result = lib.rpmverCmp(handles[a], handles[b])
    print(a, b, (result > 0) - (result < 0), sep="\t")
for handle in handles.values():
    lib.rpmverFree(handle)
