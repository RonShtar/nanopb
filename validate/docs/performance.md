# Validation performance

What a validated packet costs, which parts of it matter, and the
compile-time switches that change it. All numbers come from
`validate/tests/c/validate_benchmark` (see [Measuring](#measuring)); run it on your own
target, since the ratios carry over better than the absolute times.

## Where the time goes

A packet filter generated with `--filter=pkg.Envelope` does, per packet:

1. **`pb_decode` of the entrypoint** into a struct. This is the largest part:
   cost grows with the bytes in the packet and the number of fields, and is
   governed by the nanopb options below. It also uses most of the stack
   (about 2 KB in the benchmark, for nanopb's field iterators and stream).
2. **`pb_validate_<Envelope>()`**, which recurses into sub-messages, repeated
   sub-messages and the selected oneof arm. Each rule is a comparison, a
   `strlen`-based string check or a short loop (email, hostname, IP). On a
   passing packet every rule runs once; with early exit (the default) a
   failing packet stops at its first violation.
3. **Dispatch**: for a oneof entrypoint, a `switch` on `which_<oneof>`; for an
   `Any` entrypoint, a rolling hash of `type_url` plus one `strcmp`, then
   `pb_decode` and validation of the payload.

Costs that used to be on this path and no longer are:

- The filter used to fill a `pb_violations_t` (2.3 KB: 16 entries with a
  128-byte path each) on every packet. Release builds now pass `NULL`, so a
  validator only answers pass/fail and keeps no path stack.
- `<Msg>_init_zero` was copied into the decode structs before `pb_decode`,
  which initializes every field anyway.
- With oneof dispatch, the selected arm was validated twice: once by the
  entrypoint validator and once by the dispatch.

## Protocol filters: what a packet costs

A protocol filter (`<protocol>_udp` / `_tcp`) decodes every message with nanopb's
`pb_decode` and checks it with the same generated validators as everywhere else; it has
no decoder of its own. What it does to keep the per-packet cost down:

- **The outer `Any` is read in place** (`pb_filter_read_any()` in `pb_validate.c`, built on
  `pb_decode_tag` / `pb_skip_field`): `type_url` and `value` point into the receive buffer,
  so no `Any` struct is cleared or filled and nothing is copied.
- **The `type_url` is looked up in a sorted table** (`pb_filter_find_route()`): one pass
  over the URL for the hash of the name, a binary search, one string compare.
- **Each message is checked in its own function**, called through the table, so an `Any`
  level costs the stack of that message only, not of the largest message of the protocol.
- **Release builds pass `NULL` to the validators**: pass/fail only, no violations buffer.

`validate/tests/py/test_protocol_filter_corpus.py` runs every protocol at `-O2`, `-O0`, with
`PB_FIELD_32BIT PB_BUFFER_ONLY PB_NO_ERRMSG` and with `PB_VALIDATE_FILTER_STATIC_BUFFERS` on
the generated packets (each must get its expected verdict) plus duplicated fields,
truncations, bit flips, inserted and deleted bytes and over-long varints, and requires the
same verdict from every build.

Measured on a PC (x86-64, zig/clang 21, `-O2`, ns per packet, the generated valid and
invalid packets, best of 5 × 3000 rounds):

| protocol | `-O2` | `-O2` + `PB_BUFFER_ONLY PB_NO_ERRMSG` |
|---|---|---|
| `fleet` (stress example, 98 packets) | 575 | 466 |
| `kinds` (every kind of field, 73 packets) | 1260 | 945 |

Until 2026-11 a protocol filter had a second, generated decoder per message type that
filled the structs without `pb_decode`. It was 3.5-5x faster on these packets (`fleet` 167 ns,
`kinds` 242 ns) but was a second protobuf decoder to read and maintain, so it was removed;
the verdicts are identical (compared on 29 000 packets in three build configurations before
it went). If a filter is too slow on your target, in order of effect: compile the generated
files and nanopb with optimization (below), `PB_BUFFER_ONLY` + `PB_NO_ERRMSG` (about 20 %),
a tight `--any-value-size` and tight `max_count` / `max_size` (smaller structs to clear and
copy).

<a name="protocol-filters-any-compile-flags-and-packet-sizes"></a>
## Protocol filters (`Any`): compile flags and packet sizes

The sections below were measured earlier, on the same `pb_decode` path; the advice still holds. Measured on a PC (zig/clang 21, `camera_udp` and `fleet_udp`,
best of 5 × 200000 calls). Your target's numbers differ; the ratios carry over.

**1. Compile the generated `.c` files with optimization.** Most of the validation code is
`static inline` in `pb_validate.h` and macros in the generated files, and a header is
compiled with the flags of the `.c` that includes it. An optimized `libprotobuf-nanopb.a`
does not help the generated files:

| `camera` packet | all `-O0` | library `-O2`, generated `-O0` | all `-O2` |
|---|---|---|---|
| small `Frame{id}`, 38 B | 750 ns | 230 ns | **110 ns** |
| medium `Frame{id, thumbnail, ts}`, 66 B | 1520 ns | 340 ns | **210 ns** |
| nested `Packet(Any(Frame))`, 105 B | 2455 ns | 630 ns | **355 ns** |

Per file in CMake, if the rest of the build must stay at `-O0`:

```cmake
set_source_files_properties(filter/camera/camera.pb.c filter/camera/camera_validate.c
                            PROPERTIES COMPILE_OPTIONS -O2)
```

or with GCC `gen --optimize O2` (Wireshark: the "GCC optimization" field of Set protos
directory), which puts `#pragma GCC optimize ("O2")` at the top of every generated `.c`
(before its includes, so the inline header code is covered too). Other compilers ignore it.

**2. The outer `Any` is read in place.** The filter takes `type_url` and the payload
straight from the receive buffer: no `Any` struct is cleared or filled and nothing is
copied. That made small packets 18-40 % faster than before (`camera`: 185 -> 110 ns) and,
with a large `Any.value`, up to 5x (`fleet` `SetMode`: 590 -> 105 ns). The packet can be as
large as `<PROTOCOL>_MAX_SIZE`, independent of `Any.value`.

**3. Big packets cost struct size × nesting, not bytes.** Every nested decode clears the
whole message struct (nanopb zeroes static arrays), and a message with `Any` fields holds
`max_count × sizeof(Any)` bytes. `fleet`, from a 43-byte `SetMode` to a 3 KB `Batch` of
`Batch`es (more than an Ethernet MTU), at `-O2`:

| packet | bytes | `Any.value` 4096 | `Any.value` computed (1053) |
|---|---|---|---|
| `SetMode` | 43 | 105 ns | 95 ns |
| `Imu` | 60 | 295 ns | 295 ns |
| `Envelope` (`Frame` with 4 `Any`s) | 318 | 5505 ns | 2905 ns |
| `Batch` of 3 `Envelope`s | 1008 | 18220 ns | 9455 ns |
| `Batch` of 3 `Batch`es | 3078 | 56700 ns | 29060 ns |

So keep `Any.value` at the size `gen` computes (raise `--any-value-size` only when deeper
nesting needs it), and keep `max_count` of repeated `Any` fields as low as the protocol allows.

**4. Fragments.** The filter needs the whole packet: a UDP datagram larger than the MTU is
reassembled by the IP stack before the socket returns it, so the filter sees it complete; a
filter placed on raw IP fragments cannot decode a fragment on its own. Over TCP, pass one
complete framed message. Size the receive buffer with `<PROTOCOL>_MAX_SIZE`.

## Measured

`validate/tests/c/validate_benchmark`, a 124-byte `Envelope { version, oneof body:
Telemetry { device, seq, 8 x Reading { sensor, value, unit }, contact } }`,
`-O2`, x86-64, zig cc 21 (clang). `bad_first` breaks the first rule checked,
`bad_last` the last one.

Default build, ns per packet:

| operation | valid | bad_first | bad_last | peak stack |
|---|---|---|---|---|
| `pb_decode` only | 1140 | 1179 | 1125 | 2040 B |
| `pb_decode` + `pb_validate_Envelope(&msg, &violations)` | 1616 | 1481 | 1620 | 4360 B |
| `pb_decode` + `pb_validate_Envelope(&msg, NULL)` | 1238 | 1148 | 1208 | 2040 B |
| `Envelope_filter_udp()` | 1245 | 1163 | 1219 | 2088 B |
| `Envelope_filter_udp()` before inline compares (below) | 1350 | 1143 | 1319 | 2088 B |

So on this schema validation adds under 10% on top of decoding when it only
has to answer pass/fail, and about 40% when it fills a violations buffer.

Numeric comparisons, string length / prefix checks and item index tracking
are inline in the check macros (`PB_VALIDATE_COMPARE`,
`pb_validate_string_inline`, `PB_VALIDATE_PUSH_INDEX`): the rule type is a
constant in generated code, so a check folds to one compare with no call, and
index paths are only tracked when a violations buffer is collecting. That
halved the validation part (about 200 ns to 100 ns per packet here) and made
the generated validators 4% smaller at `-Os`.

The filter (valid packet) per build configuration:

| configuration | ns | peak stack |
|---|---|---|
| default | 1245 | 2088 B |
| `PB_BUFFER_ONLY` + `PB_NO_ERRMSG` | 984 | 1984 B |
| `PB_VALIDATE_FILTER_STATIC_BUFFERS` | 1315 | 1832 B |
| `PB_VALIDATE_DEBUG` | 2065 | 8376 B |

`validate/tests/py/test_performance.py` runs this benchmark and fails if
the filter costs more than 1.25 x decoding, if dropping costs more than
accepting, or if stack use grows past its budget.

## Switches

Defines must be the same for every file of a build (they change struct
layouts), so set them on the compiler command line or in a common header
included before `pb.h`.

Validation (`pb_validate.h`):

| define | default | effect |
|---|---|---|
| `PB_VALIDATE_EARLY_EXIT` | 1 | Stop at the first violation. 0 runs every rule even after a failure. |
| `PB_VALIDATE_DEBUG` | off | Collect every violation with value-formatted messages; filter drop logs give every detail (rule id, values, nanopb's decode error). About 1.6x slower and 4x the stack in the benchmark. Development builds only; `gen --optimize` is skipped in them (they keep e.g. `-O0 -g3`). |
| `PB_VALIDATE_MAX_VIOLATIONS` | 16 | Entries in `pb_violations_t`. Its size is roughly this times `PB_VALIDATE_MAX_PATH_LENGTH`; only matters when you pass a buffer. |
| `PB_VALIDATE_MAX_PATH_LENGTH` | 128 | Bytes for one violation's field path. Set it to your longest dotted path + 1. |
| `PB_VALIDATE_MAX_PATH_DEPTH` | 16 | Path segments tracked while validating with a buffer. Set it to your deepest nesting (fields + array indexes; a map with `keys`/`values` rules needs 3: `counts`, `[i]`, `key`). |
| `PB_VALIDATE_FILTER_STATIC_BUFFERS` | off | Filters decode into `static` structs instead of the stack. Saves the size of the entrypoint (and `Any` payload) struct per call, but the filter is then not reentrant: do not call the same filter from two threads or from an interrupt. |
| `PB_VALIDATE_FILTER_LOG(fmt, ...)` | no-op | Filter logging hook (printf-style or one string). Receives one line per dropped packet in every build (`[decode]` or `[validation]`, with the generated file and line), plus the reasons when `PB_VALIDATE_FILTER_REASONS` is on. |
| `PB_VALIDATE_FILTER_RULE(reason, path, id, message)` | printf-style via `PB_VALIDATE_FILTER_LOG` | With `PB_VALIDATE_FILTER_REASONS`: one call per violated rule after the drop line (release: `id` and `message` empty, the line of the check in `message`). |
| `PB_VALIDATE_FILTER_REASONS` | on with `PB_VALIDATE_FILTER_LOG_CTX` or `PB_VALIDATE_DEBUG` | After a drop, log why: the violated rules (release: field path + line of the check; debug: also rule id and values) or where `pb_decode` stopped. A dropped packet is validated a second time with a `pb_violations_t` (on the stack, static with `PB_VALIDATE_FILTER_STATIC_BUFFERS`); accepted packets cost nothing extra. |
| `PB_VALIDATE_FILTER_NO_REASONS` | off | Only the drop line, never the reasons (no second pass, no `pb_violations_t`). |
| `PB_VALIDATE_NO_LOCATION` | off | Leave out the `(file.c:line)` of drop lines and of `pb_violation_t.where`. |
| `PB_VALIDATE_FILTER_DROP(filter, reason)` | one string via `PB_VALIDATE_FILTER_LOG` | Called once per dropped packet, on the reject path only; accepted packets never pay for it. |
| `PB_VALIDATE_FILTER_LOG_CTX(ctx, msg)` | not defined | Define it to log with the `ctx` passed to `_udp`/`_tcp`: every drop then calls it with one string instead of `PB_VALIDATE_FILTER_DROP`. |
| `PB_VALIDATE_FILTER_DROP_CTX(ctx, filter, reason)` | `PB_VALIDATE_FILTER_LOG_CTX` if defined, else `PB_VALIDATE_FILTER_DROP` | What the generated filters call for every drop. |
| `PB_VALIDATE_FILTER_RULE_CTX(ctx, reason, path, id, message)` | one joined string to `PB_VALIDATE_FILTER_LOG_CTX` if defined, else `PB_VALIDATE_FILTER_RULE` | With `PB_VALIDATE_FILTER_REASONS`: the per-rule call the filters make, with `ctx`. |
| `PB_VALIDATE_FILTER_MAX_ANY_DEPTH` | 4 | Protocol filters (`--protocol-filter`): levels of `Any` resolved inside each other. Each level keeps one decoded message on the stack; with `PB_VALIDATE_FILTER_STATIC_BUFFERS` a message gets a static struct (one per level if it holds `Any` fields). Defined in `pb_validate.h`: same value for every file. |

nanopb (`pb.h`, see [reference](../../docs/reference.md#compilation-options)):

| define | effect on validated decoding |
|---|---|
| `PB_BUFFER_ONLY` | Decode from memory buffers only (no stream callbacks). The biggest single speedup for filters: about 20% here. |
| `PB_NO_ERRMSG` | No error strings; smaller code, slightly faster. Filters only use the return value anyway. |
| `PB_WITHOUT_64BIT` | No 64-bit integer support; faster on 8/16-bit MCUs. Only possible if the schema has no 64-bit fields. |
| `PB_FIELD_32BIT` | Needed for large tags, fields or arrays (the generator tells you); makes descriptors larger and decoding slightly slower. |
| `PB_VALIDATE_UTF8` | pb_decode checks that strings are UTF-8: extra cost per string byte. Independent of validate.proto rules. |
| `PB_ENABLE_MALLOC` | Needed for pointer fields; filters with static storage do not need it. |

Schema choices matter as much as switches:

- `max_size` / `max_count` set the struct size, which is what a filter keeps
  on its stack (or in static storage). Keep them tight.
- Every field with rules costs a check on every packet; string format rules
  (`email`, `hostname`, `ip`) walk the string, the others are comparisons.
- Callback fields (no `max_size` / `max_count`) are not validated at all.

## Recommended for MCU filters

```
-DPB_BUFFER_ONLY -DPB_NO_ERRMSG
-DPB_VALIDATE_FILTER_STATIC_BUFFERS     # only if the filter is never re-entered
-DPB_VALIDATE_MAX_PATH_DEPTH=<your depth> -DPB_VALIDATE_MAX_PATH_LENGTH=<longest path + 1>
```

Keep `PB_VALIDATE_EARLY_EXIT` at 1 and `PB_VALIDATE_DEBUG` off. Call the
generated filters, or validators with a `NULL` buffer, on the hot path; pass
a `pb_violations_t` only where you report why a message was rejected.

<a name="measuring"></a>
## Measuring

    python validate/tests/c/validate_benchmark/bench.py [--iterations N] [--cc "arm-none-eabi-gcc ..."]

builds the benchmark in each configuration above and prints the tables in
markdown. Timings are the best of 7 runs; the peak stack is measured by
painting the stack before each call. The SConscript in the same directory
runs it with a few iterations as part of the test suite, checking that
valid packets pass and broken ones are rejected.
