## map

```text
new obfuscated source
  -> top-level wrapper / dispatcher
  -> host-bound callback gate
  -> chunk decoder
  -> _PN rebuilt
  -> base85 package
  -> _HB-masked local keys
  -> HMAC/ChaCha package decrypt
  -> _d buffer
  -> remap table + LZ decompress
  -> VM1 byte stream
  -> VM1 parser
  -> P40 entry
  -> final server-sim payload
```

---

## what changed from the old sample

```text
1. added a top-level dispatcher around the real loader
2. added a host-bound callback name:
   bvnnnbxaxxxu2uu3u2v2wxvmr13muuyybxabll

3. added _HBR / _HBC / _HB gate
4. masked key material with _HBX
5. changed VM parser mask constants
6. changed final payload completely
```

---

## main facts

```text
outer _PN length:       33,865 chars
outer _PN hash:         0xC58D7A09

base85 package size:    27,089 bytes
package magic:          0x05000001
declared output size:   26,260 bytes
segment count:          20

decrypted _d size:      26,260 bytes
_d hash:                0xAC11DFE8

VM byte stream size:    30,896 bytes
VM version:             9
VM type flag:           3
VM string count:        63
VM prototype count:     40
entry prototype:        P40
```

---

## host-bound gate

```text
_HBR comes from the outer wrapper env callback.

callback name:
bvnnnbxaxxxu2uu3u2v2wxvmr13muuyybxabll
```

```text
_HBC(1, 170344264, 0x77A4DB51)
 -> _HBT = [0xF04DADEF, 0xC9C9305C, 0x1C416D04, 0x22B342D1]

_HB = _HBT[1] xor _HBT[2] xor _HBT[3]
_HB = 0x25C5F0B7
```

### why it still leaked

```text
the hostbound callback was created in the same outer file.
so the _HB value could still be reproduced statically.
```

---

## chunk decoder

```lua
local function decode_chunk(s, a, b)
    local out = table.create(#s)
    local state = bit32.bxor(a, b) % 0x100000000

    for i = 1, #s do
        state = bit32.bxor(state, i)
        state = bit32.bxor(state, 73244475)
        state = (state * 1000003) % 0x100000000

        out[i] = string.char(
            bit32.bxor(string.byte(s, i, i), state % 256)
        )
    end

    return table.concat(out)
end
```

### constants

```text
xor constant: 73,244,475
multiplier:   1,000,003
```

---

## _PN rebuild

```text
order table count:       101
key table count:         109
decoded chunks:          109
temp chunks:             8

rebuilt _PN length:      33,865 chars
rebuilt _PN hash:        0xC58D7A09
```

### why it leaked

```text
the random chunk names changed, but the rebuild order was still local.
```

---

## local keys

### raw key groups

```text
TEKA = 3685486207
TEKB = 1178129734
TMKA = 718449166
TMKB = 239024671
TNNA = 515893396
TNNB = 3438749184
THMA = 3759289309
THMB = 3278791103
```

### final key idea

```text
raw key material is decoded
then _HBX masks it using _HB
then package decrypt uses final EK/MK/NN
```

```text
final EK:
c30a298f13dc8d6a1b32a18d773c816c58d49efefaa87579d1bdee586910b1de

final MK:
ec02d8b1f5e06f2aa08a1f07a271b21802665bf636948d5c0411ee2bedd043c4

final NN:
00cb51f220b8d5ffb17b99a2
```

### why it still leaked

```text
_HB was new, but the thing that produced _HB was also local.
so the final keys were still recoverable.
```

---

## package decrypt

```text
base85 decoded package: 27,089 bytes
magic:                  0x05000001
output size:            26,260 bytes
segment count:          20
HMAC checks:            passed for all segments
```

```text
decrypted _d length:    26,260 bytes
_d hash:                0xAC11DFE8
```

---

## VM parser

```text
VM version:             9
VM type flag:           3
string count:           63
prototype count:        40
entry:                  P40
```

### parser change

```text
old parser was not reused directly.
this sample changed the instruction mask formula.
```

```text
prototype mask base: 0x8E192D51
instruction mask:
((word_index * 0xF1) + 38 + selected_mask_byte) & 0xFF

aux seed constants:
0x9E3779B9
0x85EBCA6B
0xC2B2AE35
```

---

## strings recovered

```text
push
bit32
mix32
nextRandom
checksumText
Player_%02d
NA
EU
BR
SEA
OCE
JP
makePlayer
mythic
rare
common
grantInventory
createSession
appendAudit
schedule
crystal
relay
cipher
anchor
signal
vector
pulse
shard
initializeMarket
scoreItem
recomputePlayerScore
flagPlayer
runTrade
processQueue
bootstrapPlayers
closeSessions
buildSummary
main
```

---

## output strings recovered

```text
[nullx-server] %s %s
[nullx-server] players=%d audits=%d flags=%d queue=%d
[nullx-server] top=%s score=%d hash=%08X
```

---

## final behavior

```text
the final payload is a fake server simulation.
it does not match the old "have fun kid" sample.
```

it builds:

```text
server metadata:
- Name = NullX Pentest Standalone Server
- Version = 2026.04.26

config:
- MaxPlayers = 18
- TickCount = 36
- Seed = 783421
- StartingCredits = 1250
- InventorySlots = 8
- RiskLimit = 73
```

then it creates:

```text
18 fake players
18 sessions
inventory for players
market items
audit log
queue entries
scoreboard
summary table
```

---

## confirmed run result

```text
players:    18
audits:     54
flags:      0
queue:      144
top user:   900407
top score:  4890
audit hash: 0x14C375C3
```

### print output

```text
[nullx-server] NullX Pentest Standalone Server 2026.04.26
[nullx-server] players=18 audits=54 flags=0 queue=144
[nullx-server] top=900407 score=4890 hash=14C375C3
```

---

## weak points still used

```text
1. local callback still produced _HB
2. local chunk decoder
3. local _PN order table
4. local base85 decoder
5. local key decoder
6. local HMAC/ChaCha package reader
7. local decompressor
8. local VM parser
9. local VM dispatcher
10. real payload strings survived in the VM string pool
```

---

## to kio!

```text
the patch made the sample harder. the new _HB gate and dispatcher did slow me down.

but it still leaked because the callback that creates _HB is also in the same client file. once _HB was reproduced, the keys decrypted normally.the VM parsed and the final payload behavior was recovered.

this new samplesrc is a fake nullx server simulation. it creates players/sessions/inventory/market/audit/queue data and prints nullx-server summary lines.
```
