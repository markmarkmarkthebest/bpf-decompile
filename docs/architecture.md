# Architecture

```
serialized input
   │  parsers.py        parse / detect format
   ▼
Program                 insn.py: validated list of (code, jt, jf, k)
   │  symbolic.py       symbolic execution
   ▼
decision DAG            Branch(cmp, true, false) / ACCEPT / REJECT
   │  mdd.py            prune tests decided by earlier ones
   ├──────────────────────────────┐
   │  boolexpr.py  structure      │  candidates.py  propose primitives
   ▼                              │  pcap.py        compile each with libpcap
and / or / not of comparisons     │  mdd.py         canonical semantics
   │  render.py                   │  lift.py        search a combination
   ▼                              ▼
raw filter string           high-level filter string
   └──────────────┬───────────────┘
                  │  verify.py + vm.py   recompile, compare on packets
                  ▼
               checked result
```

`api.py` ties the stages together; `cli.py` wraps it for the shell.

## Worked example

`ip and udp dst port 53`, as printed by `tcpdump -d`:

```
(000) ldh      [12]
(001) jeq      #0x800           jt 2    jf 10
(002) ldb      [23]
(003) jeq      #0x11            jt 4    jf 10
(004) ldh      [20]
(005) jset     #0x1fff          jt 10   jf 6
(006) ldxb     4*([14]&0xf)
(007) ldh      [x + 16]
(008) jeq      #0x35            jt 9    jf 10
(009) ret      #262144
(010) ret      #0
```

### 1. Symbolic execution (`symbolic.py`)

cBPF only jumps forward, so the program is a DAG and can be executed along
every path. Registers hold *expressions* instead of numbers:

| After | A | X |
| --- | --- | --- |
| 000 | `Load(12, 2)` | |
| 002 | `Load(23, 1)` | |
| 006 | | `(Load(14, 1) & 0xf) << 2` |
| 007 | `Load(((Load(14, 1) & 0xf) << 2) + 16, 2)` | |

Each conditional jump becomes a `Branch` on a `Cmp`; each `ret` a leaf. The
result for the example is a chain of four tests:

```
Load(12,2) == 0x800 ─► Load(23,1) == 0x11 ─► Load(20,2) & 0x1fff == 0 ─► Load(X+16,2) == 0x35 ─► ACCEPT
        (every false edge goes to REJECT)
```

Details that matter:

- **Three comparison operators.** `jeq`, `jgt`, `jge` map to `==`, `>`, `>=`.
  `jset k` is stored as `(A & k) == 0` with the branches swapped.
- **Scratch memory and `tax`/`txa`** are resolved away: only expressions over
  packet bytes and the packet length remain.
- **Liveness.** Two paths reaching the same instruction share a node if the
  registers that are still read afterwards are equal. Dead registers are
  ignored, which keeps the DAG from growing exponentially.
- **Untested loads.** A load rejects packets that are too short even if its
  value is never compared. Such loads are kept as an always-true test
  (`ether[100] >= 0`) on the accepting path.
- **Unsupported.** Loads at offsets ≥ `0x80000000` are Linux ancillary data
  (`SKF_AD_*`) and raise `UnsupportedProgramError`.

### 1b. Pruning (`mdd.Space.prune`)

Along a path, earlier tests restrict what later ones can return:
`ether[12:2] = 0x806` cannot hold after `ether[12:2] = 0x800` did. Tests
decided that way are removed, together with everything only they led to.
libpcap's optimizer leaves many of these behind, and unoptimized code is
full of them. A program whose accepting paths all disappear rejects every
packet (`greater 100 and less 50` compiles, but nothing passes) and is
reported as `UnsupportedProgramError`.

Where a test is dropped because both outcomes lead to the same place, its
loads are kept as `load >= 0` guards, for the same reason as untested loads.

### 2a. Raw form (`boolexpr.py`, `render.py`)

`structure()` rebuilds short-circuit operators. A node `(c, T, F)` is merged
with a child that shares a successor:

```
(c, T, (c2, T, F2))  →  (c or c2,      T,  F2)
(c, T, (c2, T2, T))  →  (c or not c2,  T,  T2)
(c, (c2, T2, F), F)  →  (c and c2,     T2, F)
(c, (c2, F, T2), F)  →  (c and not c2, T2, F)
```

What cannot be merged becomes `(c and T) or (not c and F)`. The order of the
tests is preserved, so the result performs the same loads on every path and
agrees with the original on truncated packets too, provided it is compiled
without libpcap's optimizer, which removes loads that cannot change the
outcome.

`render()` prints pcap syntax. pcap gives `and` and `or` the same
precedence, so nested groups are always parenthesized. The example becomes:

```
ether[12:2] = 0x800 and ether[23] = 0x11 and ether[20:2] & 0x1fff = 0
    and ether[((ether[14] & 0xf) << 2) + 16:2] = 0x35
```

### 2b. High-level form (`candidates.py`, `mdd.py`, `lift.py`)

Matching bytecode patterns does not survive libpcap's optimizer: the code
for `udp and not port 53` contains neither the code for `udp` nor the code
for `port 53`. The lifter therefore compares *meaning*, with libpcap itself
as the reference.

**Propose.** `candidates.generate()` looks at the constants in the DAG and
proposes filter fragments. For the example: `ip`, `udp`, `ip proto 17`,
`port 53`, `dst port 53`, `udp dst port 53`, ... plus byte tests such as
`udp[2:2] = 0x35` and `ether[23] = 0x11`. Proposals only need to be
plausible: a wrong one is never selected.

**Compile.** Each candidate is compiled with libpcap and symbolically
executed like the input.

**Canonicalize.** `mdd.Space` converts all DAGs to canonical functions.
Every compared expression is a *term*; the constants it is compared with
split its value range into classes (`ether[12:2]`: below `0x800`, `0x800`,
between, `0x86dd`, above). A filter is a reduced ordered decision diagram
over the terms, so two filters are equivalent exactly when they get the same
node. This also knows that `ether[12:2]` cannot be `0x800` and `0x86dd` at
once, which a diagram over independent booleans would not.

**Search.** `lift._Synthesizer` looks for an expression `E` with
`lower ≤ E ≤ upper`, starting with both bounds equal to the program:

1. A literal (candidate or negated candidate) between the bounds is the
   answer.
2. *Conjunction:* every literal containing `lower` can be and-ed; the rest
   only has to be right inside those literals (`upper` grows).
3. *Disjunction:* every literal inside `upper` can be or-ed; the rest only
   has to cover what they miss (`lower` shrinks).
4. *Covering:* what is left is covered point by point. Take a point of
   `lower` that is not covered yet and and together literals that are true
   there until the conjunction fits inside `upper`; repeat. This gives
   `(a and b) or (c and d)`. Doing the same for the complement and negating
   gives `(a or b) and (c or d)`. The lighter of the results wins
   (`lift.weight`).

Steps 2 and 3 never discard a solution, so all applicable literals are taken
at once and the superfluous ones removed afterwards: first those implied by
a more specific one, then the least preferred, and finally each survivor is
exchanged for a simpler literal where that stays correct. For the example
the conjunction step collects `ip`, `udp`, `ip proto 17`, `dst port 53`,
`udp dst port 53`, ... and minimization leaves `ip and udp dst port 53`.

Step 4 is complete: the conjunction of *all* literals true at a point is the
smallest set the candidates can tell apart, so if that does not fit inside
`upper`, no combination of the candidates equals the program and
`NotLiftableError` is the right answer.

Candidates have a level: `PRIMITIVE`, `ACCESSOR` (`tcp[13] & 2 != 0`) or
`RAW` (`ether[100] = 7`). Strict decompilation searches with primitives
only and raises `NotLiftableError` when that fails; non-strict searches with
all levels and falls back to the raw form.

### 3. Verification (`verify.py`, `vm.py`)

`verify()` recompiles the result and compares it with the input. Identical
bytecode passes immediately. Otherwise packets are built for the paths of
both decision DAGs (each condition along a path is forced by writing the
bytes it reads), on zeroed and random backgrounds, and both programs run in
the reference interpreter `vm.run`.

Packets on which a program reads out of bounds are skipped unless
`truncated=True`, because the high-level form does not promise the same
order of tests. `decompile_raw(verify=True)` checks them as well, against
the unoptimized compilation of its result (`optimize=False`).

## Guarantees

| | Full packets | Truncated packets |
| --- | --- | --- |
| `decompile_raw` | equivalent by construction | equivalent by construction, when compiled unoptimized |
| `decompile` | equivalent by canonical-form equality | not guaranteed |

Two caveats on the canonical form: terms are treated as independent, so
related terms (`ether[54]` and `ether[54:2]`) can make the search miss a
valid answer, never accept a wrong one; and division by a zero register,
which aborts a cBPF program, is not modelled.
