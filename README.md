# Cairn

Toy hash function in D, a sponge over a new 1536-bit permutation.
Nobody has analyzed it. Do not use it to protect anything.

- Cairn128 and Cairn256, with digest, XOF, keyed and context modes.
- Tree mode above 8 KiB, with SIMD across leaves and threads through `putParallel`.
- Conforms to the Phobos `std.digest` API.
- Clean-room C23 reference in `c/`, written from SPEC.md alone. `make -C c check` runs the spec vectors.

See [SPEC.md](SPEC.md) for the algorithm and test vectors.

## Usage

```d
import cairn;

ubyte[32] d = cairn128Of("abc");

Cairn256 h;
h.start(key, context);
h.put(data);
ubyte[64] tag = h.finish();

Cairn128 x;
x.put(data);
x.squeeze(output); // XOF, any length
```

## Tools

Run with `dub run -b release-nobounds --single tools/<name>.d`.

| Tool | Purpose |
|------|---------|
| `diffusion.d` | Rounds until full forward and backward diffusion |
| `trails.d` | Differential and linear trail search |
| `fuzz.d` | Compares every way of splitting input across calls |
| `hugevec.d` | Test vectors at 2^32 and 2^32+1 bytes |

For GDC, pass `-fno-weak-templates`, which makes it about 3.5 times faster.

## License

0BSD, see [LICENSE](LICENSE).
