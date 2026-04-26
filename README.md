## map

```text
outer Luau source
  -> dead guard / junk math removed
  -> chunk decoder found
  -> decoded chunk table
  -> _PN rebuilt
  -> base85 package
  -> local keys recovered
  -> HMAC/ChaCha package decrypt
  -> _d buffer
  -> remap table + LZ decompress
  -> VM1 bytecode
  -> VM1 parser
  -> entry chain
  -> P85 nested loader
  -> second _PN-style blob
  -> nested base85 package
  -> nested _d buffer
  -> VM2 byte stream
  -> P43 parser
  -> VM2 prototypes
  -> final behavior
```

---

## main facts

```text
outer _PN length:      68,190 chars
outer _PN hash:        0xE54DC34A

base85 package size:   54,552 bytes
decrypted _d size:     53,661 bytes
_d hash:               0x2C9188D1

VM1 bytecode size:     61,831 bytes
VM version:            9
VM type flag:          3
VM1 string count:      292
VM1 prototype count:   89

entry prototype:       P89
nested loader proto:   P85
P85 instruction count: 1,880
P85 constants:         355
P85 child prototypes:  37
```

```text
P85 table.concat result:      9,905 chars
second-stage _PN hash:        0xE95A56D6

nested package size:          7,924 bytes
nested package magic:         0x05000001
nested output size:           7,609 bytes
nested segment count:         4

nested _d size:               7,609 bytes
nested _d hash:               0x7EC4C87E

VM2 byte stream size:         8,179 bytes
VM2 header:                   version 9, type flag 3
VM2 string count:             26
VM2 prototype count:          21
VM2 entry prototype:          P21
```

---

## junk checks

### pattern

```lua
local _eA = 1741417871 + 0x4BAACC90
local _eB = 7109086 + 27121612
local _eC = (((_eA + _eB) % 0x100000000) + 0x61835790) % 0x100000000
local _eD = {_eA, _eB, _eC}

if _eD[1] == 0 and _eD[2] == 1 and _eD[3] == 2 then
    qsxxzwvuw33wvuvI1summlqpq = 1
end
```

### why it leaked

```text
_eD is made from fixed numbers.
the check can never be true.
so this part was just junk and could be ignored.
```

### result

```text
dead junk blocks were skipped.
only the real decode path mattered.
```

---

## fake decoy branch

### pattern

```lua
local v0012zyI11pryxxnnuvuuu = ((1361769873 + 0x11074E6F) + 164409140)

if ((v0012zyI11pryxxnnuvuuu % 97) - (v0012zyI11pryxxnnuvuuu % 97)) ~= 0 then
    -- huge encrypted-looking decoy table
end
```

### simplified

```text
(x % 97) - (x % 97) == 0
0 ~= 0 == false
```

### why it leaked

```text
the big scary encrypted-looking table was behind a check that never runs.
so it was just a fake branch.
```

---

## chunk decoder

### recovered code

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
state init:   bxor(a, b) mod 2^32
```

### why it leaked

```text
the decoder was inside the script.
once the formula was copied, the encoded chunks could be decoded offline.
```

---

## rebuilding _PN

### pattern

```lua
-- conceptually:
for i = 1, #order do
    local n = order[i]
    local key = key_table[n]
    chunks[i] = decoded_chunk_map[key]
end

local _PN = table.concat(chunks)
```

### why it leaked

```text
the chunks had random names, but the order table was still there.
that gave away how to rebuild the real blob.
```

### result

```text
decoded chunk count used: 209
_PN length:              68,190 chars
_PN hash:                0xE54DC34A
```

---

## base85

### alphabet

```text
0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+-;<=>?@^_`{|}~
```

### decode

```python
alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+-;<=>?@^_`{|}~"

def base85_decode(s):
    table = {c: i for i, c in enumerate(alphabet)}
    out = bytearray()

    for i in range(0, len(s), 5):
        block = s[i:i+5]
        value = 0

        for ch in block:
            value = value * 85 + table[ch]

        out.extend(value.to_bytes(4, "big"))

    return bytes(out)
```

### why it leaked

```text
the alphabet was in the loader.
the decode logic was also in the loader.
so after _PN was rebuilt, this layer was easy to undo.
```

---

## local keys

### key decoder

```lua
local function decode_key_string(s, a, b)
    local out = table.create(#s)
    local state = a

    for i = 1, #s do
        state = (state * 1664525 + 1013904223 + i + b) % 0x100000000
        local k = bit32.band(bit32.bxor(bit32.rshift(state, 11), state), 255)
        out[i] = string.char(bit32.bxor(string.byte(s, i, i), k))
    end

    return table.concat(out)
end
```

### keys found

```text
TEKA xor TEKB -> 32-byte ChaCha key
TMKA xor TMKB -> 32-byte HMAC key
TNNA xor TNNB -> 12-byte nonce
THMA xor THMB -> 256-byte opcode/remap material
```

nested P85 did the same idea:

```text
group 1 xor group 2 -> 32-byte ChaCha key
group 3 xor group 4 -> 32-byte HMAC key
group 5 xor group 6 -> 12-byte nonce
group 7 xor group 8 -> 256-byte VM/op remap material
```

### why it leaked

```text
the encrypted data and the keys were in the same file.
the crypto itself was not the weak part.
the weak part was that the keys were local.
```

---

## package format

### package header

```text
magic:         0x05000001
output size:   53,661 bytes
segment count: 19
```

nested package:

```text
magic:         0x05000001
output size:   7,609 bytes
segment count: 4
```

### segment layout

```text
flags / output offset
counter
cipher length
16-byte HMAC tag
ciphertext
```

### check

```python
tag = hmac_sha256(hmac_key, segment_header + nonce + ciphertext)[:16]
```

### decrypt

```text
ChaCha20-like stream
32-byte key
12-byte nonce
32-bit counter
```

### why it leaked

```text
the package reader was local.
the HMAC key was local.
the decrypt key was local.
so the package could be verified and decrypted offline.
```

---

## hashes helped

### examples

```text
outer _PN hash:        0xE54DC34A
outer _d hash:         0x2C9188D1
opcode/remap hash:     0x0E5E3D5D

second-stage _PN hash: 0xE95A56D6
nested _d hash:        0x7EC4C87E
VM2 remap hash:        0x65D65519
VM2 bytecode hash:     0x8AEBAA0D
```

### why it leaked

```text
the hashes were meant to catch tampering.
but they also proved when a layer was decoded correctly.
so each hash match was basically a checkpoint.
```

---

## decompressor

### recovered code

```python
def decompress(data):
    out = bytearray()
    p = 0

    while p < len(data):
        ctrl = data[p]
        p += 1

        if ctrl < 128:
            n = ctrl + 1
            out.extend(data[p:p+n])
            p += n
        else:
            n = ctrl - 128 + 4
            offset = data[p] | (data[p + 1] << 8)
            p += 2

            start = len(out) - offset
            for _ in range(n):
                out.append(out[start])
                start += 1

    return bytes(out)
```

### why it leaked

```text
the decompressor was also local.
after _d was decrypted, the VM bytecode could be expanded.
```

---

## VM parser

### VM1 info

```text
VM version:          9
type flag:           3
string pool entries: 292
prototype count:     89
entry prototype:     P89
nested loader:       P85
```

### VM2 info

```text
VM version:          9
type flag:           3
string pool entries: 26
prototype count:     21
entry prototype:     P21
```

### why it leaked

```text
the VM parser was in the loader.
that gave away strings, constants, prototypes, instructions, and the entry point.
```

---

## VM opcodes

### groups mapped

```text
LOADNIL
LOADB
LOADI16
LOADK
MOVE

GETGLOBAL
SETGLOBAL
GETIMPORT
GETUPVAL
SETUPVAL
CLOSEUPVALS

GETTABLE
SETTABLE
GETTABLEK
SETTABLEK

NEWCLOSURE
NAMECALL
CALL
RETURN

JUMP
JUMPIF
JUMPIFNOT
JUMPIFEQ
JUMPIFLE
JUMPIFLT

ADD
SUB
MUL
DIV
MOD
POW
IDIV

CONCAT
NOT
UNM
LEN

NEWTABLE
DUPTABLE
SETLIST

FORNPREP
FORNLOOP
FORGPREP
FORGLOOP

VARARG
```

### why it leaked

```text
once the VM handlers were mapped, the bytecode could be followed.
the VM hid the look of the code, not the meaning forever.
```

---

## nested loader

### entry chain

```text
P89 -> P88 -> P87 -> P86 -> P85
```

### what P85 did

```text
P85 was not the final script logic.
P85 rebuilt another encoded package.
```

### output from P85

```text
P85 table.concat result: 9,905 chars
hash:                    0xE95A56D6
```

### why it leaked

```text
the nested layer used the same general trick again.
it added time, but not a new secret.
```

---

## VM2 parser change

### first issue

```text
outer parser started parsing VM2 but failed on invalid opcode.
failure point: prototype 1, third instruction.
observed raw opcode: 201
outer opcode table size: 83 semantic entries
```

### cause

```text
VM2 used a slightly different parser/mask/remap style.
that parser was inside P43/P44.
```

### P43 constants

```text
seed constant:       0x8D2B7727
golden-ratio const:  0x9E3779B9
mix multiplier 1:    0x85EBCA6B
mix multiplier 2:    0xC2B2AE35
mask base candidate: 192
mask multiplier:     71
```

### result

```text
VM2 parsed end-to-end
VM2 prototypes: 21
VM2 entry:      P21
```

### why it leaked

```text
the parser changed, but the changed parser was still inside the previous layer.
translating P43 fixed it.
```

---

## emulator fixes

### lua truthiness

```python
def lua_truthy(v):
    return v is not None and v is not False
```

```text
python treats empty lists/strings/dicts as false.
lua only treats nil and false as false.
```

### lazy math

bad:

```python
ops = [
    a + b,
    a - b,
    a * b,
    a / b,
    a ** b,  # evaluated even when not selected
]
result = ops[index]
```

fixed:

```python
if op == "ADD":
    result = a + b
elif op == "SUB":
    result = a - b
elif op == "MUL":
    result = a * b
elif op == "DIV":
    result = a / b
elif op == "POW":
    result = a ** b
```

### upvalues

bad:

```python
self.upvalues = upvalues or []
```

fixed:

```python
self.upvalues = [] if upvalues is None else upvalues
```

### lua multi-return

```lua
print(string.gsub("have fun kid", "Lol", "Lol"))
```

result:

```text
print("have fun kid", 0)
```

---

## real strings found

### names/labels

```text
printMessageVariantA
printMessageVariantB
uselessComputation
nestedPrinter
randomPrinter
fakeLogicBranch
redundantLoopLayer
delayedPrinter
tableObfuscation
spamLayers
```

### main string

```text
have fun kid
```

### other strings

```text
print
pairs
string
math
task
char
tonumber
concat
100
50
20
5
```

---

## prototype map

```text
P21 = main entry
P1  = printMessageVariantA
P2  = printMessageVariantB
P5  = uselessComputation
P7  = nestedPrinter
P12 = randomPrinter
P14 = fakeLogicBranch
P15 = redundantLoopLayer
P17 = delayedPrinter
P19 = tableObfuscation
P20 = spamLayers
```

---

## output

### run result

```text
281 total print calls
256 calls: print("have fun kid")
25 calls:  print("have fun kid", 0)
```

### final behavior

```text
the final payload repeatedly prints "have fun kid".
```

### not seen in final VM2

```text
loadstring
HttpGet
webhook
RemoteEvent
RemoteFunction
Roblox service access
credential/token logging
executor API usage in final payload
```

---

## behavior sketch

```lua
local msg = "have fun kid"

local function printMessageVariantA()
    for _ = 1, (tonumber("5") or 5) do
        print(msg)
    end
end

local function printMessageVariantB()
    local values = {}
    for i = 1, 10 do
        values[i] = msg
    end
    for _, value in pairs(values) do
        print(value)
    end
end

local function uselessComputation()
    local acc = 0
    for i = 1, 1000 do
        acc = acc + i
    end

    local function passthrough(...)
        return ...
    end
    return passthrough(acc)
end

local function nestedPrinter(n)
    if n <= 1 then
        print(msg)
        return
    end
    return nestedPrinter(n - 1)
end

local function directPrinter()
    print(msg)
end

local function reverseStringPrinter()
    print(string.reverse(msg))
end

local function rebuiltBySubPrinter()
    local out = ""
    for i = 1, #msg do
        out = out .. msg:sub(i, i)
    end
    print(out)
end

local function randomPrinter()
    local choices = {
        directPrinter,
        reverseStringPrinter,
        rebuiltBySubPrinter,
    }

    for _ = 1, (tonumber("20") or 20) do
        local f = choices[math.random(1, #choices)]
        f()
    end
end

local function boolNoise(x)
    return not not x
end

local function fakeLogicBranch()
    local r = math.random(1, 100)

    if r == 25 then
        return printMessageVariantA()
    elseif r == 50 then
        return printMessageVariantB()
    elseif boolNoise(r < 75) then
        return nestedPrinter(3)
    else
        return randomPrinter()
    end
end

local function redundantLoopLayer()
    for _ = 1, 10 do
        for _ = 1, 5 do
            print(msg)
        end
    end
end

local function delayedPrinterCallback()
    print(msg)
end

local function delayedPrinter()
    for i = 1, 10 do
        task.delay(i * 0.1, delayedPrinterCallback)
    end
end

local function tableObfuscation()
    local bytes = {}
    for i = 1, #msg do
        bytes[i] = string.byte(msg:sub(i, i))
    end

    local out = ""
    for i = 1, #bytes do
        out = out .. string.char(bytes[i])
    end

    local checksum = 0
    for _, value in ipairs({138, 7857, 2483, 3360}) do
        checksum = ((checksum + value) * 33) % 2147483647
    end

    if checksum == 0 then
        error("", 0)
    end

    print(out)
end

local function spamLayers()
    for _ = 1, 3 do
        printMessageVariantA()
        uselessComputation()
        printMessageVariantB()
    end
end


for _ = 1, (tonumber("5") or 5) do
    fakeLogicBranch()
    task.wait(0.1)
end

spamLayers()
redundantLoopLayer()
delayedPrinter()
tableObfuscation()

for _ = 1, (tonumber("20") or 20) do
    nestedPrinter(2)
end

for i = 1, (tonumber("50") or 50) do
    if i % 2 == 0 then
        print(msg)
    else
        print(string.gsub(msg, "Lol", "Lol"))
    end
end

for _ = 1, (tonumber("100") or 100) do
    print(msg)
end
```
