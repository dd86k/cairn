# Cairn

Toy hash function in D, a sponge over a new 1536-bit permutation.
Nobody has analyzed it. Do not use it to protect anything.

- Cairn128 and Cairn256, with digest, XOF, keyed and context modes.
- Tree mode above 8 KiB, with SIMD across leaves and threads through `putParallel`.
- Conforms to the Phobos `std.digest` API.
- HMAC with the rate as block size, and constant-time tag checks.
- Clean-room C23 reference in `c/`, written from SPEC.md alone. `make -C c check` runs the spec vectors.

See [SPEC.md](SPEC.md) for the algorithm and test vectors.

## Usage

```d
import cairn;

ubyte[32] d = cairn128Of("abc");
ubyte[64] k = cairn256Keyed(key, context, data);
ubyte[] o = cairn128Xof(100, data, key, context); // or fill a buffer: cairn128Xof(buf, data)

Cairn256 h;
h.start(key, context);
h.put(data);
ubyte[64] tag = h.finish();

Cairn128 x;
x.put(data);
x.squeeze(output); // XOF, any length

h.put(data); // finish kept key and context
bool ok = h.verify(tag); // constant time

Cairn128HMAC m = Cairn128HMAC(key);
m.put(data);
ubyte[32] mac = m.finish();
```

## Tools

Run with `dub run -b release-nobounds --single tools/<name>.d`.

| Tool | Purpose |
|------|---------|
| `diffusion.d` | Rounds until full forward and backward diffusion |
| `trails.d` | Differential and linear trail search, SAT bounds through cadical |
| `fuzz.d` | Compares every way of splitting input across calls |
| `xcheck.d` | Compares digest, XOF and HMAC against the C reference, needs `make` and a C23 compiler |
| `hugevec.d` | Test vectors at 2^32 and 2^32+1 bytes |
| `bench.d` | Speed per message size, threads and permutation width, in MB/s and cycles per byte |

For GDC, pass `-fno-weak-templates`, which makes it about 3 times faster. It needs one
gdc call over all sources, through dub it fails to link. LDC hashes 8 leaves at once
only with AVX2 enabled, such as `-mcpu=native`.

## License

0BSD, see [LICENSE](LICENSE).
