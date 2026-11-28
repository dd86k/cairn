# Cairn, spec version 1 (draft)

Toy hash function. Nobody has analyzed it. Do not use it to protect anything.

## Parameter sets

| Name     | Security | Rate  | Capacity | Digest |
|----------|----------|-------|----------|--------|
| Cairn128 | 128 bit  | 160 B | 256 bit  | 32 B   |
| Cairn256 | 256 bit  | 128 B | 512 bit  | 64 B   |

The XOF output of either set has any length.

## Permutation

The state is 24 lanes of 64 bits, `A[y][x]` with plane `y` in 0..2 and lane `x` in 0..7.
Lane index is `8y + x` and byte `i` of the state is byte `i % 8` of lane `i / 8`, little endian.
`<<<` is a left rotation, indices on `x` are mod 8. 16 rounds, round `r` is:

```
theta     P[x] = A[0][x] ^ A[1][x] ^ A[2][x]
          E[x] = (P[x-1] <<< 7) ^ (P[x-3] <<< 29)
          A[y][x] ^= E[x]
rho-west  A[1][x] = A[1][x-1]
          A[2][x] = A[2][x] <<< 23
iota      A[0][0] ^= RC[r]
chi       A[y][x] ^= ~A[y+1][x] & A[y+2][x]      (y+1, y+2 mod 3, all planes read before writing)
rho-east  A[1][x] = A[1][x] <<< 1
          A[2][x] = A[2][x-3] <<< 17
```

`RC[r]` is output `r + 1` of splitmix64 started at state 0, so `RC[0] = 0xE220A8397B1DCDAF`.

Measured diffusion (`tools/diffusion.d`): forward, every output bit depends on every input bit after 5 rounds.
Backward, the same holds after 2 rounds. 16 rounds is 3.2 times the forward figure.

Trail weights (`tools/trails.d`). Each active chi column costs weight 2 for differential and linear trails.
The tool reproduces the published Xoodoo minima (2 rounds 8, 3 rounds 36) on Xoodoo's geometry.

| Rounds | Differential | Linear |
|--------|--------------|--------|
| 2 | 8, exact | 8, exact |
| 3 | 36 found, at least 24 proven | 36 found, at least 24 proven |

The lightest 3-round trails have 2, 2 and 14 active columns. Their first theta step is in the kernel.
The proof covers trails with a round of at most 3 active columns. Trails with more active columns in every round weigh at least 24.
NOTE: There is no multi-round bound yet. Chaining the 3-round bound guarantees only 122 over 16 rounds.

## Sponge

Every sponge starts at zero with a parameter word XORed into lane 23, which is always in the capacity.
The word's bytes, low first, are `'C' 'a' 'i' 'r' 'n'`, version `0x01`, security in bytes (16 or 32), flags.

| Flag | Meaning |
|------|---------|
| 0x01 | key prefix present |
| 0x02 | context prefix present |
| 0x04 | tree leaf sponge |
| 0x08 | XORed in before the last permutation call of a full leaf |

Input is XORed into the rate. A full block is permuted only when more input or padding follows.
Padding XORs a domain byte at the next position and `0x80` into the last rate byte, then permutes.
Output is read from the rate, with a permutation call before each further block.

| Domain | Meaning |
|--------|---------|
| 0x01 | digest, message of at most one chunk |
| 0x02 | XOF, message of at most one chunk |
| 0x03 | last leaf, shorter than a chunk |
| 0x04 | digest, tree root |
| 0x05 | XOF, tree root |

## Root input

```
[LEB128(len(key)) key] [LEB128(len(context)) context] message-part
```

Each prefix is present only when non-empty, and its flag says so.
Keyed, personalized and plain hashing therefore differ, and the output commits to key, context and message.

## Tree

The chunk size `B` is 8192 bytes.

- If the message is at most `B` bytes, the root absorbs it whole and pads with 0x01 or 0x02.
- Otherwise the root absorbs the first `B` bytes. Each later chunk `C` goes to a leaf sponge with flag 0x04.
  - A full chunk (`B` bytes) is absorbed and closed by XORing flag 0x08 into lane 23, then one permutation call. No padding.
  - A last chunk shorter than `B` is padded with 0x03.

  The first `cv` bytes of the leaf output (32 or 64) are the chaining value, and the root absorbs them in order.
  The root then pads with 0x04 or 0x05.

Leaves are independent, so they can be hashed in parallel, with SIMD across leaves and with threads.
A full leaf needs 52 permutation calls for Cairn128 and 64 for Cairn256.

## Security claims

These are generic sponge bounds, assuming the permutation behaves like a random one.
- Indifferentiable from a random oracle up to about `2^(c/2)` queries.
- Collision, preimage and second preimage resistance of `min(2^(c/2), output bound)`.
- Keyed mode is a keyed sponge. Its multi-user bound loses about `log2(users)` bits.
- The tree coding is injective: the domain byte separates single-chunk input from tree input, leaves and root.
  The prefix lengths, the fixed first chunk and the fixed chaining value size make the root input parse uniquely.

## Test vectors

All are hex. "pattern" means byte `i` is `i % 251`.

| Input | Cairn128 | Cairn256 |
|-------|----------|----------|
| `""` | `bec3aa959bcf926f8640eb6a29fcdcb6152bb80f7ea32841e2479b2ec8fe565f` | `504e17f697dd472577c0a10bd5ebbe371844262846e24fc38ed3bade930e8647`<br>`1365bcd51dba0661aa27f129100a7e258124d131ef4cd66c4d2774e99faabc9b` |
| `"abc"` | `d7bc3c42090e39bc5819501defbcb2c1e585eb077b9c4b07d19b85a1830fd905` | `fd2e113bf2181c2a72b00a9e36440d2e5e0750f29e95243385879e8bd50e4146`<br>`252df4fb96b791a2102295af47e2307dd55c6409db85ddab6de30ecb04d6244a` |
| key `"key"`, context `"ctx"`, `"abc"` | `86dca001d4879739d0976db58bbdf4530fe01bd68382aea9665de63a87412f1a` | `6dae8238b5b9a86d4218fd3399c693ab533ad29833302442e6a6de882e593ae6`<br>`b2e16ebef35ae7fe660ab1d9e51ac044d63008492c8425c0a526309bf8fe6c3f` |
| pattern, 8193 B | `f798258aa76f28321f8ef7db298b4b8c23bdbfb49f2eccf2fd587f19c9dee488` | `280852dd6aebd8eef5d613b1c8bf593ed8120a6d9865b860a1ffa445d385fc55`<br>`1718e2437b3d7e32682a87bfbce621bbbd0498dacb22ac9e7d5982fc11c598ce` |
| pattern, 40961 B | `ad87a3d286ccc2fa4a43c659cdc9078e3edd6716cb1e0a9789a61ace27ee9207` | `6953d9d72aa9bbe129e851273df57638e675318dd5b0a78b3475bc15d99cc129`<br>`652b5f42bcdf5af4c94b46fc4da622afa0cdccacacab77974c53054cb1b0ef28` |
| pattern, 2^32 B | `7532005683d6f01c39db7fefcde9ce78fa25359464c203b3b29f3af5851431fd` | `16aa8a14b7717e1ca3260a7e22a5fe25f138fcb6d7687b91cbc733e66db7a9a6`<br>`f424b92ac184258180b113afeb50cd5a985e583140036c461106624f15e1345d` |
| pattern, 2^32+1 B | `578186b1605ae78e2489a6f5222b8fbcbba50573c0ff5f1d88d335a120da0533` | `54d749435a876f992e64d9dd9e8adf59825521000b223331382d73803f0b560b`<br>`f8b1d1acb78b69c4ab6fbdd6b893c8c0946c582c6c41183798af0e10f40dbadc` |

XOF, Cairn128, `"abc"`, 40 bytes:
`cbf4f88e5c6019c85de2277e084aa27e71278c5b45058a34f9b918af6a77482d16aa47f8ae9a1e19`

Every conforming implementation must reproduce the 2^32 vectors from a single call and from chunked input.
`tools/hugevec.d` checks single `put`, odd 1000003-byte pieces and `putParallel`.
