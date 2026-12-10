# nanopb tools for Wireshark

New to the tools? Start with the step-by-step user guide,
[wireshark.md](wireshark.md): installation, a first
run, everyday tasks, using the generated C, and updating nanopb. This page is
the reference.

Two Lua plugins for Wireshark, for Windows and Linux:

| File | What it does |
|------|--------------|
| `nanopb_studio.lua` | Adds a **Tools > nanopb** menu. From a directory of `.proto` files it generates merged nanopb C code with validation and packet filters, and one capture of test packets that pass or are dropped by validation. |
| `nanopb_any_dissector.lua` | A protobuf dissector that decodes nested messages recursively, resolves `google.protobuf.Any` by its `type_url`, and checks every packet against your `validate.proto` rules: **Validation: PASSED** or **DROPPED**, exactly as the generated nanopb filter would decide. |

The Lua side only collects input and shows results. The work happens in
`validate/nanopb_validate` (`python -m nanopb_validate`), which uses this repository's generator,
validation plugin and data generator. Everything the menu does can also be run
from a terminal (see [Command line](#command-line)).

**Contents**

- [Requirements](#requirements)
- [Protos directory layout](#protos-directory-layout)
- [Installing](#installing)
- [Using it](#using-it)
- [Validation in Wireshark](#validation-in-wireshark)
- [Live test in Wireshark](#live-test-in-wireshark)
- [Stress example: many protos, one output](#stress-example-many-protos-one-output)
- [Command line](#command-line)
- [Troubleshooting](#troubleshooting)
- [Tests](#tests)

<a name="requirements"></a>
## Requirements

- Wireshark 3.6 or newer with Lua support. Check that **Help > About Wireshark > Wireshark** says "with Lua".
- Python 3.8+ with the generator dependencies:

      python -m pip install protobuf grpcio-tools

  On Windows, `python3` is often only the Microsoft Store stub; use `python` or the full path to `python.exe`.

<a name="protos-directory-layout"></a>
## Protos directory layout

Each subdirectory of the protos directory that contains `.proto` files is a
**unit**. A unit is generated as one C source and one header. Put each
`.options` file next to its `.proto`, as usual for nanopb.

```
my_protos/
  telemetry/            -> telemetry.pb.c/.h + telemetry_validate.c/.h
    common.proto
    common.options
    telemetry.proto
    telemetry.options
  envelope/             -> envelope.pb.c/.h + envelope_validate.c/.h
    envelope.proto      (import "payloads.proto"; import "google/protobuf/any.proto";)
    payloads.proto
```

- Imports may be relative to the unit (`import "payloads.proto";`) or to the protos directory (`import "envelope/payloads.proto";`).
- Extra include directories can be added as `extra_includes = "dir1;dir2"` in `<plugins>/nanopb/studio_config.luadata`.
- Imported files from outside the unit, such as `google/protobuf/any.proto`, are generated and merged into the unit too. Each unit is self-contained.
- If no `google/protobuf/any.options` is found on the include path, `Any` gets static storage of `type_url` 128 / `value` 256 bytes (`validate/nanopb_validate/wireshark_include/google/protobuf/any.options`). Your own file takes precedence.

`validate/tests/py/fixtures/protos` is a working example; `validate/tests/py/fixtures/rules` uses every validation rule.

<a name="installing"></a>
## Installing

One command, run with the Python that has the requirements:

    python validate/nanopb_validate wireshark install

It installs into your personal Lua plugins folder (**Help > About Wireshark >
Folders > Personal Lua Plugins**; `%APPDATA%\Wireshark\plugins` on Windows,
`~/.local/lib/wireshark/plugins` on Linux, or `--plugins-dir <folder>`):

- `nanopb_studio.lua` and `nanopb_any_dissector.lua`;
- `nanopb/project/`: a copy of the generator, the nanopb runtime (`pb*.c/.h`, `pb_validate.*`) and the backend. The plugin uses this copy, so it never needs to know where this repository is. The Lua sources inside it are named `.lua.src`, because Wireshark loads every `.lua` file below the plugins folder;
- `nanopb/studio_config.luadata`: the Python to use and your last directories and port map.

Then restart Wireshark or press Ctrl+Shift+L (**Analyze > Reload Lua Plugins**).
Run `wireshark install` again after updating this repository. All its options: [README, section 2](../README.md#2-install-the-wireshark-tools). With `--dev` the
plugin runs this checkout directly instead of a copy.

<a name="using-it"></a>
## Using it

**Tools > nanopb** has five items. Set protos directory and Add nanopb rules to buf protos
are described below; the generate actions each ask only for

- **Input**: the protos directory with your unit subdirectories, and
- **Output directory** (empty = `<input>/../nanopb_out`),

both prefilled with what you used last. The generate actions then show the
units found in the input: click a unit to select or deselect it (all start
selected), or use **Select all** / **Select none**, then press **Generate**.

| Menu | Result |
|------|--------|
| Generate C (merged + validation) | `<output>/<unit>/<unit>.pb.c/.h` and `<unit>_validate.c/.h` |
| Generate test packets (passed + dropped) | `<output>/nanopb_test_packets.pcapng`, opened in Wireshark, plus the packets as C arrays and hex streams in `<output>/<unit>/packets/` |
| About | paths, Python, port map |

### Generating C code

Each unit gets four files in `<output>/<unit>/`, and nothing else. All protos
of the unit, and everything they import, are merged in dependency order, with
the includes between them removed:

| file | contents |
|------|----------|
| `<unit>.pb.h` / `<unit>.pb.c` | every message struct, descriptor and `PB_BIND` (all `.pb.h`/`.pb.c` of the unit), plus the protocol filter `<unit>_udp` / `_tcp` (one per unit, named after its folder) and its core |
| `<unit>_validate.h` / `<unit>_validate.c` | every validator `<protocol>_validate_<msg>()` (all `_validate.h`/`_validate.c` from the validate plugin, see `docs/validation.md`) |
| `common/` | when several units are generated together with the runtime: the nanopb runtime, once. Imports from outside a unit folder carry the unit's prefix (`<unit>_google_protobuf_Any`), so units never clash |

`<unit>_validate.h` includes `<unit>.pb.h`; `<unit>.pb.c` includes
`<unit>_validate.h` because the filters call the validators. Without
`--no-validate` you always add all four files to your project.

A unit that another unit imports (e.g. `shared`, imported by `fleet` as
`shared/units.proto`) is already inside the importer's files, so the unit list
starts with it deselected and marked "already merged into fleet". Generating
both and linking them together would define the same symbols twice.

Generating takes a few seconds per unit; Wireshark does not respond meanwhile.

`<unit>_validate.h` exports, for every message,

```c
bool <protocol>_validate_<msg>(const <protocol>_<msg> *msg, pb_violations_t *violations);  /* violations may be NULL */
```

and `<unit>.pb.h` exports packet filters that decode, validate and return `0`
(accept) or `-1` (drop).

**One filter for the whole protocol.** A unit (protocol) that uses
`google.protobuf.Any` gets

```c
int <unit>_udp(void *ctx, const uint8_t *packet, size_t packet_size);
int <unit>_tcp(void *ctx, const uint8_t *packet, size_t packet_size, bool is_to_server);
```

Every packet is a `google.protobuf.Any`, and its `type_url` is the opcode: a
`switch` on it picks any message of the unit (e.g.
`type.googleapis.com/fleet.envelope.Envelope`), which is decoded and validated.
`Any` fields inside it are resolved by their URL the same way, recursively. An
unknown `type_url`, or `Any` nested deeper than `PB_VALIDATE_FILTER_MAX_ANY_DEPTH`
(4), is dropped. Oneofs are ordinary fields here, and are not used as opcodes. See
`--protocol-filter` in `docs/validation.md`. A unit whose `.proto` files never use
`Any` but that has several root messages gets the same protocol filter: its packets
are `google.protobuf.Any` too (as `packets` writes them and the dissector reads them),
and `google/protobuf/any.proto` is compiled with the unit for it.

**Root-message filter.** Only for a protocol that does **not** use `Any` and has exactly
one root message (or when a port map is given): the filter's packet is that message itself,
under the same name:

```c
int <unit>_udp(void *ctx, const uint8_t *packet, size_t packet_size);
int <unit>_tcp(void *ctx, const uint8_t *packet, size_t packet_size, bool is_to_server);
```

The entrypoints are the messages of the port map (the one the dissector uses);
without one, the unit's root messages (those no other message of the unit uses
as a field or Any payload). An entrypoint whose dispatch would be ambiguous
(e.g. two `Any` fields) gets a `single`-mode filter: decode and validate the
entrypoint itself. The result window lists the exported filters.

Drag the four files into a firmware project that already has the nanopb
runtime (`pb.h`, `pb_common.*`, `pb_encode.*`, `pb_decode.*`, `pb_validate.*`,
`pb_filter_macros.h` from this repository) on its include path; the generated
code uses `#include <pb.h>`:

    gcc -I out/envelope -I path/to/nanopb -c out/envelope/envelope.pb.c out/envelope/envelope_validate.c

The result window also prints, per unit, the smallest validation buffers that
fit its schema, e.g. `-DPB_VALIDATE_MAX_PATH_DEPTH=2
-DPB_VALIDATE_MAX_PATH_LENGTH=19` for the stress `fleet` unit (the defaults are
16 and 128). A validator reports paths relative to its own message, so a path
is at most a field name plus an array index. These shrink `pb_violations_t`
(2.3 KB by default) and the per-validator context; they are optional and must
be the same for every file of the build, the library's `pb_validate.c` included
(the same holds for `PB_VALIDATE_MAX_VIOLATIONS`, `_MAX_MESSAGE_LENGTH`,
`PB_VALIDATE_DEBUG` and `PB_FIELD_32BIT`). A mismatch used to corrupt memory at run
time (the library wrote a 128-byte path into the generated code's 10-byte one); the
values are now part of the runtime's link names, so it fails to link instead:
`undefined reference to pb_validate_context_push_field_d1_l10_v16_m256_rel_f16`. For what else costs time and stack
on the hot path, and the build switches that matter, see
[performance.md](performance.md).

`gen --with-runtime` on the command line also copies those runtime files
next to the generated ones, so the folder builds on its own.

### Generating test packets

One button makes a capture with, for every message of the selected units,

- valid samples (expected **PASSED**), and
- one sample per validation rule, breaking exactly that rule (expected **DROPPED**),

from `validate/nanopb_validate/datagen.py`. Sample values respect nanopb's
limits (`max_size`, `max_count`, ...), so a dropped packet is dropped by the
validator, not by a decode error. Rules that cannot be broken with decodable
data, or that the C validator does not enforce, are listed as not generated.

Every message is wrapped in a `google.protobuf.Any` (its `type_url` is the
opcode, as for `<unit>_udp`), and sent on its protocol's own UDP port:
the first selected protocol on `udp/16000`, the next on 16001, and so on. That port
is mapped to the protocol, as a **Decode As** would (see [Protocols and Decode
As](#protocols-and-decode-as)). The verdicts are what `<unit>_udp`
decides. Protocols without `Any` are skipped. On the command line,
`gen-packets --mode ports` gives the older layout instead. In that layout,
root messages are sent raw on their own port (from 15000), and the others are
sent as `Any` on `udp/15999`.

The backend refreshes the dissector and schema in your plugins folder, the
capture opens, and Lua plugins reload when the schema changed. The result
window has **Show dropped only** (filter `nanopb.validation == "dropped"`),
**Show all** and **Open output folder**. Next to the capture:

- `nanopb_test_packets.json`: per frame the message, port, expected verdict, violated field and rule, seed and bytes;
- `nanopb_test_packets.txt`: the same as a table, plus what was not generated;
- `<unit>/packets/c_arrays/c_arrays_passed.txt` and `c_arrays_dropped.txt`: every packet of that verdict as a C array (`static const uint8_t packet_<frame>_<Message>_<verdict>[]`, with a comment naming the broken rule), ready to feed to `<unit>_udp` in a unit test;
- `<unit>/packets/raw_data/<Message>_passed.txt` and `<Message>_dropped.txt`: one hex stream per line, for every message (empty when it has no packet of that verdict);
- `<unit>/packets/pcap/<unit>_all.pcapng`, `_passed.pcapng`, `_dropped.pcapng`: that unit's packets as captures (all, or one verdict), in the format of the main capture.

Every rule is tested from both sides: one DROPPED packet that breaks it and one PASSED packet with the field at the limit the rule allows (`lte`/`gte`: the bound itself, `lt`/`gt`: the closest value inside, `min_len`/`max_len`: exactly that length, `min_items`/`max_items`: exactly that many entries; other rules: a valid value of that field). The comment of such a PASSED packet says `field=... rule=... at=limit`. `nanopb_test_packets.txt` ends with the rule coverage and lists any rule that has only one side (e.g. a `max_len` larger than the nanopb storage cannot be broken by a decodable packet).

The dissector schema written with the packets holds every protocol of the protos directory. A protocol protoc rejects (an import it cannot find, a syntax error) is left out of it and named in the result (`skipped_protocols`, "Left out of the dissector"), so packets for `--unit A` work even when protocol B is broken; the protocols asked for with `--unit` must compile. Loading the protos in Wireshark (`wireshark load` / `refresh`) does the same.

Each packet also carries its expectation as a packet comment
(`expect=DROPPED msg=... field=... rule=...`, column `frame.comment`).

### Dissector

The dissector loads the protos directory by itself: at Wireshark start (when a
`.proto` changed), after **Set protos directory** and after **Generate test
packets**. Every subdirectory with `.proto` files is loaded as a protocol (see [Protocols
and Decode As](#protocols-and-decode-as)), and the result window lists them.
It builds a schema from **all** units of the
protos directory, with their validation rules, and keeps your **port map**
(edit it under Edit > Preferences > Protocols > NANOPB > Port map, for example
`udp:5000=demo.envelope.Envelope,tcp:7000=demo.telemetry.Telemetry`).
Run it again whenever your `.proto` files change (Generate test packets does
this for you).

The dissector picks the root message of a packet in this order:

1. The port map entry for the packet's UDP/TCP port. You can edit the map later under **Edit > Preferences > Protocols > NANOPB > Port map**.
2. The **Default message** preference. This is useful with **Analyze > Decode As... > UDP/TCP port > NANOPB** for ports that are not in the map.
3. `google.protobuf.Any`, if **Treat unknown payload as Any** is enabled (the default) and the payload is shaped like an `Any`.
4. A raw field-number / wire-type tree.

On ports that are **not** in the map, **Detect Any on any port (heuristic)**
(on by default) claims a UDP/TCP payload only when it is a well-formed
`google.protobuf.Any` whose `type_url` names a message in the schema and whose
value is valid protobuf. Other traffic is left alone.

Whenever it meets an `Any`, it reads `type_url`, looks up the part after the
last `/` (e.g. `demo.payloads.Command`) in the schema, and decodes `value` as
that message, recursively. Unknown types are shown as bytes with an expert warning.

<a name="protocols-and-decode-as"></a>
### Protocols and Decode As

Every folder of the protos directory with messages of its own is also a
protocol, named after the folder (`fleet` -> **FLEET**, `shared` -> **SHARED**),
and all of them are loaded; Set protos directory lists them. A
folder does not have to import `google/protobuf/any.proto` for this. Only the C
`<unit>_udp` needs that, so Generate C makes it only for such folders.
There are two ways to choose one:

- **The primary protocol, for all NANOPB traffic:** **Edit > Preferences >
  Protocols > NANOPB > Protocol: fleet**. You can also right-click a NANOPB
  packet and choose **Protocol Preferences > Protocol**. Every NANOPB packet
  without a port map message is then decoded as a fleet packet. This covers
  Decode As NANOPB, detected Anys and the default message. On the command line,
  use `tshark -o nanopb.protocol:fleet`.
- **Per port:** **Analyze > Decode As... > UDP port (or TCP port) > FLEET**, or
  `tshark -d udp.port==16000,fleet` on the command line. Generate test packets
  already maps its port (16000) this way.

If Wireshark already has a protocol with the folder's name, it is called
`NANOPB_<FOLDER>` instead.

A port decoded as a protocol works like `<protocol>_udp`. The packet is
a `google.protobuf.Any`, and its `type_url` must name a message of that
protocol: otherwise it gets `filter.unknown_type`. Nested `Any` fields are
always validated, and more than 4 levels give `filter.depth`. The Protocol column shows
`FLEET` and the Info column shows the selected message, e.g.
`nanopb fleet fleet.envelope.Envelope (120 bytes) [PASSED]`. The fields are the
same as in the NANOPB tree (`nanopb.validation`, `nanopb.fleet.envelope.Envelope.version`, ...).

<a name="validation-in-wireshark"></a>
## Validation in Wireshark

Every packet decoded as a schema message gets a **Validation** subtree:

```
Validation: DROPPED (1 problem)
    numbers.i64: int64.gte - must be >= -5000000000 (got -5000000001)
        Field: numbers.i64
        Detail: must be >= -5000000000 (got -5000000001)
        [Expert Info (Warning/Protocol): ...]
```

The Info column ends in `[PASSED]` or `[DROPPED <rule> <field>]`.

| Display filter | Meaning |
|----------------|---------|
| `nanopb.validation == "dropped"` | packets the nanopb filter would reject |
| `nanopb.validation == "passed"` | packets it would accept |
| `nanopb.validation.rule == "string.min_len"` | a specific rule failed |
| `nanopb.validation.field contains "readings"` | a problem in that field |
| `nanopb.validation.violation` | expert info: a rule was violated |
| `nanopb.validation.decode` | expert info: `pb_decode` would fail |
| `nanopb.validation.unchecked` | a rule that is listed but not checked |

The verdict follows `pb_validate.c` and the code nanopb-validate generates:

- proto3 fields without presence are checked at their default value when absent (as in the C struct); `optional` fields and sub-messages only when present; a `oneof` arm only when selected;
- `required` is checked on fields with presence (the C struct has a `has_` flag);
- strings are compared up to the first NUL, lengths in bytes; bytes compare all bytes;
- `float` rule constants are compared as `float`, 64-bit values exactly;
- email, hostname, IPv4 and IPv6 use the same checks as `pb_validate.c`;
- sub-messages and `repeated` items are checked recursively, with paths such as `lists.inners[1].code`;
- a packet is also DROPPED when `pb_decode` would fail: malformed data, a string or array larger than its `max_size` / `max_count`, a wrong wire type, an out-of-range `int32`, a missing proto2 `required` field.

Differences from C, on purpose:

- all problems are listed (C stops at the first one);
- `Timestamp` rules (`gt_now`, `lt_now`, `within`) use the packet's capture time instead of the clock;
- with **Validate Any payloads** (on by default) the message inside an `Any` is validated too, as the filter of an `Any` entrypoint does; plain `pb_validate_<msg>()` does not look into `Any`.

Not checked, and never a reason to drop (nanopb-validate refuses to generate C
code for them): `string.pattern`, `min_bytes` / `max_bytes`,
`oneof_required`, `map.no_sparse`, and the message rules `requires`, `mutex`,
`at_least`. Rules of callback fields (no `max_size` / `max_count`) are listed
as not checked, since `pb_validate` skips them.

Preferences (**Edit > Preferences > Protocols > NANOPB**): **Check validation
rules** (on) and **Validate Any payloads** (on).

Limitations of the dissector:

- Each UDP datagram or TCP segment payload is decoded as one whole message. There is no TCP reassembly or length-prefix framing.
- Groups (proto2) are reported as unsupported.

<a name="live-test-in-wireshark"></a>
## Live test in Wireshark

`tests/live/live_test.py` checks both plugins in your real Wireshark. Its test
packets (`tests/live/cases.py`) have exactly known contents and verdicts:

- `Any` → `Command`,
- nested `Any` → `Envelope` → `Any` → `Ping` (DROPPED: `body` only allows Ping and Command),
- a TCP Telemetry packet with every scalar kind,
- a bare `Any` on an unmapped port (heuristic),
- an unknown `Any` type (DROPPED),
- a malformed packet (DROPPED),
- a Decode As case,
- 5 generated Envelopes.

1. Install the plugins and point the studio at the test protos:

       python validate/tests/py/live/live_test.py setup

   This writes to your personal plugins folder. Add `--reset-config` if the
   studio is already configured for your own protos. Then reload Lua plugins
   in Wireshark (Ctrl+Shift+L).
2. Get the packets into Wireshark, either way:
   - `live_test.py pcap` writes `nanopb_live_test.pcap`; open it. Packet *N* is case *N*.
   - Or capture on loopback, which on Windows is the Npcap *Adapter for loopback traffic capture* and on Linux is `lo`, while running `live_test.py send` (`--repeat N`, `--interval S`).
3. Go through [`tests/py/live/CHECKLIST.md`](../tests/py/live/CHECKLIST.md). For every packet it lists the expected tree lines, verdict, expert info and a display filter, plus steps for the preferences, Decode As and every Tools > nanopb menu item.

If `tshark` is installed (Windows: `C:\Program Files\Wireshark\tshark.exe` is found automatically), the same checks run by themselves:

    python validate/tests/py/live/live_test.py verify --pcap nanopb_live_test.pcap   # the pcap from step 2
    python validate/tests/py/live/live_test.py live                                  # capture loopback + send + verify

Both print PASS/FAIL per packet. Add `--isolated` to load the dissector from
this repository with a fresh schema instead of the installed copy. This only
works when no copy is installed, since the two would clash.
`live_test.py checklist` regenerates `CHECKLIST.md` after you change the cases.

<a name="stress-example-many-protos-one-output"></a>
## Stress example: many protos, one output

`examples/stress/protos` has one unit, `fleet`, made of 6 protos. It also imports
`shared/units.proto` from another folder, plus `google/protobuf/any.proto` and
`timestamp.proto`. Together they use:

- proto2 and proto3 in one unit, with proto2 `required`/defaults;
- nested messages and nested enums;
- a 5-way `oneof`;
- a `map`;
- packed and unpacked repeated fields, and every scalar type;
- a `Timestamp`;
- several `Any` fields, including a `Batch` of `Any` that can hold Envelopes or Batches again;
- a project-specific `google/protobuf/any.options`;
- validation rules on most fields.

One command runs everything:

    python validate/examples/stress/stress_test.py            # add --install to load it into your Wireshark

It goes through these steps:

1. `gen-c` merges all 36 generated files into `nanopb_stress_out/fleet/fleet.pb.c/.h` and `fleet_validate.c/.h`, and adds the nanopb runtime.
2. `gen-data` writes samples for all 16 messages (`--count N` per message).
3. It compiles `fleet.pb.c`, `fleet_validate.c` and the runtime with `-std=c11 -pedantic -Wall -Wextra -Werror -Wconversion -Wcast-qual`. Then a generated C program decodes, validates and re-encodes every sample. nanopb always encodes repeated scalars packed, so samples with unpacked fields are compared by decoded content, not bytes. The compiler comes from `CC`, `gcc`/`clang`, or `pip install ziglang`.
4. It writes `nanopb_stress_out/stress.pcap`, and lists each packet with its expected tree in `stress_packets.txt`. The capture has:
   - 10 hand-made packets: a Frame with 3 `Any` readings, a map and a Timestamp; a `oneof` command; a proto2 status; `Any` recursion 4 levels deep; heuristic; Decode As; malformed;
   - every sample as a packet. Sample types without their own port go on the heuristic port, wrapped in an `Any` (samples larger than the project's 512-byte `Any.value` are expected to be DROPPED).
5. It dissects the capture with `tshark` and checks every packet, including its verdict.

With `--install`, the stress schema and port map go into your plugins folder,
and the studio's last input directory points at the stress protos. The ports are
`udp:5100=fleet.envelope.Envelope`, `tcp:5101=fleet.telemetry.Frame` and
`udp:5102=fleet.status.Status`, the heuristic `Any` port is `udp/5199`, and
Decode As uses `udp/5103` → `fleet.cmd.Command`. Then reload Lua plugins and
open `stress.pcap`. `live_test.py setup --reset-config` switches back to the
small test schema.

<a name="command-line"></a>
## Command line

Every menu action maps to a command of `python -m nanopb_validate` (run from
`validate/`, or `python validate/nanopb_validate ...` from the checkout). All of
them accept `-I <extra include>` and `--nanopb-root` (default: the checkout or
installed copy containing the tool).

    nanopb_validate check     P [--unit U]
    nanopb_validate gen       P --out O [--unit U] [--port-map MAP] [--no-filter] [--with-runtime] [--no-validate] [--filter-name NAME]
    nanopb_validate packets   P --out O [--unit U] [--mode ports|protocol] [--protocol-port 16000] [--port-map MAP] [--any-port 15999] [--valid 2] [--max-invalid 40] [--seed 1] [--format pcapng|pcap] [--plugins-dir D | --no-install]
    nanopb_validate wireshark load    --protos-root P [--plugins-dir D] [--port-map MAP]   (same as Set protos directory; also automatic at start) (Wireshark)
    nanopb_validate wireshark install [--plugins-dir D] [--protos-root P] [--dev] [--include-prefix DIR] [--header-dir filter/{unit}] [--c-include FILE] [--h-include FILE] [--compile-if CONFIG_COMPILE_FILTER] [--optimize O2]   (saved for Generate C; also in Set protos directory; --optimize only when given)
    nanopb_validate wireshark refresh [--plugins-dir D]                                    (run by the dissector at startup)
    nanopb_validate wireshark units   --protos-root P [--names-only]

`packets --mode protocol` is what the menu runs: every message wrapped in
an `Any` on its protocol's port. The default `--mode ports` sends root messages
raw on their own port instead. `wireshark load` without `--port-map` keeps
the installed port map.

`gen-data` writes single encoded samples (`.bin`, a C array `.h`, `.hex`,
and the values as `.txt`) to `<out>/<unit>/data/`; see `docs/DATA_GENERATOR.md`.

Output is JSON followed by a final `__EXIT__=<status>` line, which the Lua side uses to detect errors.

<a name="troubleshooting"></a>
## Troubleshooting

- **"Backend did not run"**: the `python` path in `<plugins>/nanopb/studio_config.luadata` is wrong, or points to the Windows Store stub. Run `wireshark install` again with the right Python.
- **"nanopb backend not found"**: run `python validate/nanopb_validate wireshark install`.
- **`protoc failed`**: run the same subcommand in a terminal to see the full protoc error. Also check that `grpcio-tools` and `protobuf` are installed for *that* Python.
- **Menu or dissector missing**: check **Help > About Wireshark > Plugins** for load errors, and make sure the files are in the *Personal Lua Plugins* folder.
- **A packet shows no Validation subtree**: it was not decoded as a schema message (raw tree, or claimed by another protocol). Add its port to the port map.
- **`pb_callback_t` in the generated header**: a string, bytes or repeated field has no `max_size` / `max_count` in its `.options` file.

<a name="tests"></a>
## Tests

    python -m unittest discover -s validate/tests/py -v

- `test_backend.py` needs only the generator dependencies. With a C compiler (`CC`, `gcc`/`clang`, or `pip install ziglang`) it also checks that every `gen-packets` verdict is what `pb_decode` + `pb_validate` decide in C.
- `test_dissector.py` runs both Lua plugins, the live test cases, the validation rules and generated captures against a mock Wireshark API (`tests/wireshark_mock.lua`). It needs `pip install lupa` and is skipped without it.
- `test_tshark.py` dissects the live test capture and generated captures with a real `tshark` (Lua 5.2), including the `nanopb.validation == "dropped"` filter. It is skipped when `tshark` isn't found, or when a copy of the dissector is installed in the personal plugins folder.
