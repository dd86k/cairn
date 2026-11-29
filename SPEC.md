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
chi       A[y][x] ^= ~A[y+1][x] & A[y+2][x]      (y+1, y+2 mod 3)
rho-east  A[1][x] = A[1][x] <<< 1
          A[2][x] = A[2][x-3] <<< 17
```

Each step reads all lanes it uses before writing any, so rho-west, chi and rho-east are not done in place.

`RC[r]` is output `r + 1` of splitmix64 started at state 0, so `RC[0] = 0xE220A8397B1DCDAF`.

Measured diffusion (`tools/diffusion.d`): forward, every output bit depends on every input bit after 5 rounds.
Backward, the same holds after 2 rounds. 16 rounds is 3.2 times the forward figure.

Trail weights (`tools/trails.d`). Each active chi column costs weight 2 for differential and linear trails.
The bounds come from a SAT search over trails with column 0 of the first chi output active, which covers every trail up to translation.
Trails it finds are checked against the layer model. On Xoodoo's geometry it reproduces the published minima (2 rounds 8, 3 rounds 36).

| Rounds | Differential | Linear |
|--------|--------------|--------|
| 2 | 8, exact | 8, exact |
| 3 | 36, exact | 36, exact |
| 4 | at least 44 proven | at least 46 proven |

The lightest 3-round trails have 2, 2 and 14 active columns, or 14, 2 and 2 for linear trails.
The search cost grows about sevenfold per column at 4 rounds, so it stops near these figures.
NOTE: Chaining gives at least 188 over 16 rounds (four 3-round bounds and one 4-round bound). That covers Cairn128 but not Cairn256.

## Sponge

Every sponge starts at zero with a parameter word XORed into lane 23, which is always in the capacity.
The word's bytes, low first, are `'C' 'a' 'i' 'r' 'n'`, version `0x01`, security in bytes (16 or 32), flags.
So the flags are byte 7 of lane 23, which is byte 191 of the state.

| Flag | Meaning |
|------|---------|
| 0x01 | key prefix present |
| 0x02 | context prefix present |
| 0x04 | tree leaf sponge |
| 0x08 | XORed into the flags byte before the last permutation call of a full leaf |

Input is XORed into the rate. A full block is permuted only when more input or padding follows.
Padding XORs a domain byte at the next position and `0x80` into the last rate byte, then permutes.
If the rate is full, the next position is byte 0 after a permutation call.
If the next position is the last rate byte, both XOR into it.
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

Each prefix is present only when non-empty, and its flag says so. An empty key is the same as no key.
LEB128 is unsigned, 7 bits per byte, low group first, with bit 7 set on every byte but the last.
Keyed, personalized and plain hashing therefore differ, and the output commits to key, context and message.

## Tree

The chunk size `B` is 8192 bytes.

The prefix is not part of the message here. A message of exactly `B` bytes is one chunk.

- If the message is at most `B` bytes, the root absorbs the prefix and message and pads with 0x01 or 0x02.
- Otherwise the root absorbs the prefix and the first `B` message bytes. Each later chunk goes to its own leaf sponge.
  A leaf sponge has flags 0x04 only, whatever the root's flags, and absorbs no prefix.
  - A full chunk (`B` bytes) is absorbed, then flag 0x08 is XORed into the flags byte and the state is permuted once.
    There is no padding and no extra permutation call for the last full block.
  - A last chunk shorter than `B` is padded with 0x03.

  The chaining value is the first `cv` bytes of the leaf's rate after its last permutation call, `cv` being the digest size.
  The root absorbs the chaining values in chunk order.
  The root then pads with 0x04 or 0x05.

Leaves are independent, so they can be hashed in parallel, with SIMD across leaves and with threads.
A full leaf needs 52 permutation calls for Cairn128 and 64 for Cairn256.

## HMAC

HMAC (RFC 2104) uses the plain digest with block size equal to the rate, 160 or 128 bytes.
A key longer than the rate is replaced by its digest first.
Keyed mode is the native MAC and needs one pass. HMAC is for protocols that require it.
Compare tags in constant time.

## Security claims

These are generic sponge bounds, assuming the permutation behaves like a random one.
- Indifferentiable from a random oracle up to about `2^(c/2)` queries.
- Collision, preimage and second preimage resistance of `min(2^(c/2), output bound)`.
- Keyed mode is a keyed sponge. Its multi-user bound loses about `log2(users)` bits.
- The tree coding is injective: the domain byte separates single-chunk input from tree input, leaves and root.
  The prefix lengths, the fixed first chunk and the fixed chaining value size make the root input parse uniquely.

## Test vectors

All are hex. "pattern, n B" means n bytes where byte `i` is `i % 251`, for messages, keys and contexts.

| Input | Cairn128 | Cairn256 |
|-------|----------|----------|
| `""` | `bec3aa959bcf926f8640eb6a29fcdcb6152bb80f7ea32841e2479b2ec8fe565f` | `504e17f697dd472577c0a10bd5ebbe371844262846e24fc38ed3bade930e8647`<br>`1365bcd51dba0661aa27f129100a7e258124d131ef4cd66c4d2774e99faabc9b` |
| `"abc"` | `d7bc3c42090e39bc5819501defbcb2c1e585eb077b9c4b07d19b85a1830fd905` | `fd2e113bf2181c2a72b00a9e36440d2e5e0750f29e95243385879e8bd50e4146`<br>`252df4fb96b791a2102295af47e2307dd55c6409db85ddab6de30ecb04d6244a` |
| key `"key"`, context `"ctx"`, `"abc"` | `86dca001d4879739d0976db58bbdf4530fe01bd68382aea9665de63a87412f1a` | `6dae8238b5b9a86d4218fd3399c693ab533ad29833302442e6a6de882e593ae6`<br>`b2e16ebef35ae7fe660ab1d9e51ac044d63008492c8425c0a526309bf8fe6c3f` |
| key `"key"`, `"abc"` | `3c009297c7fec7c63ab4ddf78e6464d70c3cd8fceb7cd63112134934eada0408` | `3a07ac090d8e6e8b26f987a835f1075a91f75811f8484105ae863ce0ae69a90b`<br>`e1922503efa08d2ab504bb51027a26f6e0432221b5467f55d02bf9fe90665831` |
| context `"ctx"`, `"abc"` | `4a1e14c47bdde30d105b218a0c4d39af192c2c354b30a93602a9ef08c6ab40de` | `8071eca44f0dd799e73673ee1e26fd058f2164a6809a0e11be086a6f0e9b1d94`<br>`9a5cf729c8bcebbae700d6c5def6726b9fc07461e663867715b9160d80647847` |
| pattern, 8192 B | `f78b4f89932daf0dd46cecf795e5e6d3d1e14d421106389b334a33264deb3d77` | `753414d7fdcbcefd4e092790890aebd6fc245357a1f8ff27f5966d356a2057be`<br>`d58d6008f334e7391fa2fc13ee098cbc94a6d63a2952118ad503485ee74b6d08` |
| pattern, 8193 B | `f798258aa76f28321f8ef7db298b4b8c23bdbfb49f2eccf2fd587f19c9dee488` | `280852dd6aebd8eef5d613b1c8bf593ed8120a6d9865b860a1ffa445d385fc55`<br>`1718e2437b3d7e32682a87bfbce621bbbd0498dacb22ac9e7d5982fc11c598ce` |
| pattern, 40961 B | `ad87a3d286ccc2fa4a43c659cdc9078e3edd6716cb1e0a9789a61ace27ee9207` | `6953d9d72aa9bbe129e851273df57638e675318dd5b0a78b3475bc15d99cc129`<br>`652b5f42bcdf5af4c94b46fc4da622afa0cdccacacab77974c53054cb1b0ef28` |
| key pattern 200 B, context pattern 130 B, pattern 20000 B | `c72174505442a6f87ef57e1717592843b076f216b7cc6ce1d54a41793c764eca` | `1ea05f6abfd7a43769af3b040b0f416218ec61e7810e1fe505ccbada75a8be63`<br>`6b3a03d90e601d50367f6b6fde7ebea843493ba641ee451bb224ca174e7fb21e` |
| pattern, 2^32 B | `7532005683d6f01c39db7fefcde9ce78fa25359464c203b3b29f3af5851431fd` | `16aa8a14b7717e1ca3260a7e22a5fe25f138fcb6d7687b91cbc733e66db7a9a6`<br>`f424b92ac184258180b113afeb50cd5a985e583140036c461106624f15e1345d` |
| pattern, 2^32+1 B | `578186b1605ae78e2489a6f5222b8fbcbba50573c0ff5f1d88d335a120da0533` | `54d749435a876f992e64d9dd9e8adf59825521000b223331382d73803f0b560b`<br>`f8b1d1acb78b69c4ab6fbdd6b893c8c0946c582c6c41183798af0e10f40dbadc` |

XOF of `"abc"`, output bytes 0 to 39 and 288 to 319:

| | Bytes 0 to 39 | Bytes 288 to 319 |
|-|---------------|------------------|
| Cairn128 | `cbf4f88e5c6019c85de2277e084aa27e71278c5b45058a34f9b918af6a77482d16aa47f8ae9a1e19` | `2c912aff9d483cb8fc24234b26bc5c0650bcbc03294d7a297ee4faa09fe28d08` |
| Cairn256 | `c31f41bddf65dbc145ac5aa89c5363b014eea588a165813dc844438145691959d0e9b26e3fd1f68c` | `008be4509e5c54fdbf6c3f27d16b86b76811716e1cf14cec56115b3d8d5344dc` |

HMAC of `"abc"`:

| Key | Cairn128 | Cairn256 |
|-----|----------|----------|
| `"key"` | `5fdbd2f795beb0e386c5a5145720c3d8a34b9f8383c53d70da94c66ec3f1d9b5` | `c9b824122ea3dca296f6d513975f7f27c28654796acea49e81093c548ffcab49`<br>`a11b6f0ebf3f0e0f27a6f511041472ffcfdc5d361f545d368e17d15cf6d6e905` |
| pattern, 200 B | `bedc9b182251c2c8471fc4f9eea0b5d0f3b9704811303424fa42d01d9717aacd` | `b01c19479a38d163b6a7c839b539ffa6597283e28832c0c8b510701260dca291`<br>`a2472e534f45278f7dfa643eaf01e3986b700af5c166e9080a6ea9d53d3fe96e` |

Every conforming implementation must reproduce the 2^32 vectors however the input is split across calls.
`tools/hugevec.d` checks one 4 GiB input, odd 1000003-byte pieces and the threaded tree path.
