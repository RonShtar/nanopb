# Using the generated C

What `python -m nanopb_validate gen` writes, how to compile it, and every switch
that changes it. For the rules themselves see [validation.md](validation.md); for
speed and stack see [performance.md](performance.md).

**Contents**

- [Compile it](#compile-it)
- [Call a filter](#call-a-filter)
- [Log drops](#log-drops)
- [One filter per protocol](#one-filter-per-protocol)
- [Fit the generated files into your project](#fit-the-generated-files-into-your-project)
- [Static storage and `google.protobuf.Any`](#static-storage-and-googleprotobufany)
- [Speed](#speed)
- [Settings that must match in every file](#settings-that-must-match-in-every-file)

<a name="compile-it"></a>
## Compile it

Compile together:

- the generated files: `<protocol>.pb.c` and `<protocol>_validate.c`;
- nanopb's runtime: `pb_encode.c`, `pb_decode.c`, `pb_common.c`;
- our runtime: `validate/runtime/pb_validate.c`.

Add `-I` for the nanopb root and for `validate/runtime`. C99 is required (`bool`,
`inline`); the generated code itself keeps C89 declaration style.

- **Same checkout.** Use `pb_validate.c/.h` from the same checkout as the generator.
  Otherwise the generated code stops with
  `#error "pb_validate.h is older than this generated code"`.
- **Several protocols in one program.** Compile each `<out>/<protocol>/*.c` once, and
  the nanopb runtime once (`<out>/common/` when they were generated together with
  `--with-runtime`).
- **Imports from outside a protocol folder** (`google/protobuf/*`, shared protos) get
  the protocol's prefix (`camera_google_protobuf_Any`). Protocols never clash, even
  when generated separately.
- **Doxygen header.** Every generated file starts with `@file`, `@brief`, `@date` and
  `@author`. `gen --author "Name"` (or the Wireshark dialog) sets the author.

<a name="call-a-filter"></a>
## Call a filter

```c
#define PB_VALIDATE_FILTER_LOG(...) printf(__VA_ARGS__)   /* optional: see drops */
#include "fleet.pb.h"

if (fleet_udp(NULL, data, size) != 0)
    return;                     /* dropped; one log line says why */
```

`<protocol>_udp()` and `<protocol>_tcp()` decode, identify and validate an untrusted
packet. They return `0` (accept) or `-1` (drop).

`<PROTOCOL>_MAX_SIZE` in `<protocol>.pb.h` is the largest packet, for receive buffers.
The filter reads the packet's `Any` in place (nothing is copied), so this is the longest
`type_url` plus nanopb's largest `<msg>_size` plus their tags and lengths. It is not
limited by `Any.value`.

<a name="log-drops"></a>
## Log drops

**Without a context.** Every drop calls `PB_VALIDATE_FILTER_DROP(filter, reason)`, in
every build. It hands `PB_VALIDATE_FILTER_LOG` one ready-made string, so a one-argument
logger works too:

```c
#define PB_VALIDATE_FILTER_LOG(line) my_log(line)
```

Debug builds (`PB_VALIDATE_DEBUG`) also log each violated rule through
`PB_VALIDATE_FILTER_RULE(reason, path, rule_id, message)`.

**With the `ctx` you pass to `fleet_udp(ctx, ...)`.** Define
`PB_VALIDATE_FILTER_LOG_CTX` instead. Every drop then calls it with that `ctx` and one
string, and every violated rule calls it too, one string per rule, in release and in
debug builds. `pb_filter_macros.h` (`PB_LOG_*`, `PB_ERROR_*`, `PB_CHECK_*`) uses it as
well when there is no `filter.h`.

**What the log says.** Every drop is classified, in every build: `[decode]` when the
packet is not a message of the protocol (not a `google.protobuf.Any`, unknown
`type_url`, `pb_decode` failed, `Any`s nested too deep, no oneof arm), `[validation]`
when it decoded and a `validate.proto` rule failed. Every drop line ends with the
generated file and line that dropped the packet. After it, the filter says why, one
line per violated rule, with the same class in front (in a release build it validates
the dropped packet a second time, with a violations buffer; accepted packets cost
nothing extra):

| Build | Lines for one dropped packet |
|---|---|
| release, validation | `radio: drop: [validation] radio.Ping validation failed (radio.pb.c:93)`<br>`[validation] radio.Ping validation failed: inner.level (radio_validate.c:20)` |
| release, decode | `radio: drop: [decode] cannot decode radio.Ping (radio.pb.c:86)`<br>`[decode] cannot decode radio.Ping: byte 4 of 24` |
| `PB_VALIDATE_DEBUG`, validation | `radio: drop: [validation] radio.Ping validation failed (radio.pb.c:93)`<br>`[validation] radio.Ping validation failed: inner.level uint32.lte: Value must be <= 10 (got 50) (radio_validate.c:20)` |
| `PB_VALIDATE_DEBUG`, decode | `radio: drop: [decode] cannot decode radio.Ping (radio.pb.c:86)`<br>`[decode] cannot decode radio.Ping: byte 4 of 24 pb_decode: string overflow` |

So a release build names the class, the field (full path, `items[1].level` for an item
of a repeated field) and the exact line of the failed check, without the description;
a debug build adds the rule id and the values. A decode failure gives the byte
`pb_decode` stopped at, and in debug builds also nanopb's reason (it needs a build
without `PB_NO_ERRMSG`). To count or route drops by class, look at the text after
`drop: ` (`[decode]` / `[validation]`).

The reasons are on whenever `PB_VALIDATE_FILTER_LOG_CTX` is defined and in every
`PB_VALIDATE_DEBUG` build; `-DPB_VALIDATE_FILTER_NO_REASONS` keeps only the drop line,
`-DPB_VALIDATE_NO_LOCATION` drops the `(file:line)` parts. The string your logger gets
lives only during the call: copy it if the logger keeps it for later (a log queue).

The natural place for it is your `--c-include` header, which every generated `.c`
includes first:

```c
/* filter_source_include.h */
#define CONFIG_COMPILE_FILTER
void filter_error(void *ctx, const char *errorstring);
#define PB_VALIDATE_FILTER_LOG_CTX(ctx, msg) filter_error((ctx), (msg))
```

<a name="one-filter-per-protocol"></a>
## One filter per protocol

The filter is named after the protocol folder: `<protocol>_udp` / `<protocol>_tcp`.
`gen --filter-name NAME` changes the name (`{unit}` stands for the folder).

| The protocol's `.proto` files | The filter |
|---|---|
| use `google.protobuf.Any` | accepts any message of the protocol: a `switch` on its `Any` `type_url` |
| never use `Any`, several root messages | the same function: its packets are `Any`s, as `packets` and the dissector have them |
| never use `Any`, a single root message | a filter for that message itself, under the same name |

<a name="fit-the-generated-files-into-your-project"></a>
## Fit the generated files into your project

| You want | Option | Result |
|---|---|---|
| nanopb in its own folder | `--include-prefix NanoPB` | `#include <NanoPB/pb.h>`, `<NanoPB/pb_validate.h>`, ...; compile with `-I` on the folder that holds `NanoPB/`. With `--with-runtime` the runtime goes to `<out>/<p>/NanoPB/`. |
| the generated files in your tree | `--header-dir "filter/{unit}"` | the generated files include each other as `#include "filter/camera/camera_validate.h"` |
| your own header first in the `.c` files (optional) | `--c-include filter_source_include.h` | `#include "filter_source_include.h"` at the top of every generated `.c`, before the `#ifdef` |
| your own header first in the `.h` files (optional) | `--h-include project_types.h` | `#include "project_types.h"` at the top of every generated `.h` |
| compile only when enabled | `--compile-if CONFIG_COMPILE_FILTER` | `#ifdef CONFIG_COMPILE_FILTER ... #endif /* CONFIG_COMPILE_FILTER */` around the rest of each generated `.c`; without the define the `.c` files compile to nothing. The `.h` files are not wrapped: their types and prototypes are always visible |
| optimized filters in a `-O0` release build | `--optimize O2` | `#pragma GCC optimize ("O2")` in every generated `.c`, skipped in `PB_VALIDATE_DEBUG` builds (they keep your debug flags, e.g. `-O0 -g3`) |

Together:

    python -m nanopb_validate gen protos --out out \
        --header-dir "filter/{unit}" --c-include filter_source_include.h \
        --compile-if CONFIG_COMPILE_FILTER

A generated `.c` then starts with

```c
#include "filter_source_include.h"
#ifdef CONFIG_COMPILE_FILTER
...
#endif /* CONFIG_COMPILE_FILTER */
```

and a generated `.h` with its include guard (and the `--h-include` files first, if given).
`--first-include`, the older name of `--c-include`, still works.

In Wireshark these are fields of **Tools > nanopb > Set protos directory**, saved for
every Generate C. `wireshark install` takes the same options only to pre-fill them.
Each Tools > nanopb action reads them again, so an install while Wireshark is open
counts too, and Generate C lists what it put at the top of every file.

<a name="static-storage-and-googleprotobufany"></a>
## Static storage and `google.protobuf.Any`

**No callbacks, no malloc.** `gen` refuses a protocol in which any field would be a
`pb_callback_t` (string, bytes, repeated or map without `max_size` / `max_count`) or a
pointer, and names each field. `--allow-callbacks` turns that off.

**`Any` is static and sized per protocol.** `gen` prints both sizes:

- `type_url` holds exactly the longest URL it can carry: `type.googleapis.com/` + the
  longest message name (or a longer `any.in` URL) + NUL.
- `value` holds the largest maximum size nanopb computes (`#define <msg>_size`) of any
  message of the protocol, with the `Any`s inside it holding the largest message that
  has none. So every message with one level of `Any` (a `Packet { Any payload }` holding
  a `Frame`) always fits.
- Where an `Any` may hold a message that carries an `Any` itself (no `any.in`, or one
  that allows such a message), `gen` and `check` warn and name the field: deeper nesting
  fits only when that small.
- `--any-value-size N` sets the size (also a field of Set protos directory in
  Wireshark). `.options` values for `Any` are replaced.

[any-examples.md](any-examples.md) walks through a 7-file protocol that uses `Any` in
repeated fields, oneofs, sub-messages and inside other `Any`s, merged into one `.c`.

<a name="speed"></a>
## Speed

Compile the generated `.c` files with optimization. The validation code is inline in
`pb_validate.h` and compiles with the generated files' flags: `-O0` is 2-7x slower.
Either optimize those files alone (if the rest must stay `-O0`) or use
`gen --optimize O2`. Measurements by packet size:
[performance.md](performance.md#protocol-filters-any-compile-flags-and-packet-sizes).

<a name="settings-that-must-match-in-every-file"></a>
## Settings that must match in every file

Define `PB_FIELD_32BIT` (and any other `PB_*` switch) identically for every file,
nanopb's included; `check` and `gen` tell you when it is needed.

The same holds for `PB_VALIDATE_MAX_PATH_DEPTH`, `_MAX_PATH_LENGTH`, `_MAX_VIOLATIONS`,
`_MAX_MESSAGE_LENGTH` and `PB_VALIDATE_DEBUG`, `pb_validate.c` (in the library)
included. They change `pb_violations_t`, so they are part of the runtime's link names:
a mismatched build fails to link (`..._d1_l10_v16_m256_rel_f16`) instead of corrupting
memory.

`--protos-root` is the folder *above* the protocol folders (`protocols/`, holding
`camera/`, `gps/`, ...). Pointing it at one protocol's folder makes that the only
protocol.
