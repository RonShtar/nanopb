# nanopb validate

Validation, packet filters and Wireshark tools for [nanopb](../README.md).

| | |
|---|---|
| **Validators** | `validate.proto` rules in your `.proto` files become C functions, with no heap and no reflection: `<protocol>_validate_<message>()` for a protocol folder (`fleet_validate_cmd_Move()`), `pb_validate_<Message>()` for single `.proto` files. |
| **Packet filters** | `<protocol>_udp()` / `_tcp()` decode, identify and validate an untrusted packet. They return `0` (accept) or `-1` (drop, logged). |
| **Wireshark** | A dissector that decodes nested messages and `google.protobuf.Any` and shows PASSED / DROPPED per packet, plus a **Tools > nanopb** menu that does everything below. |
| **Test data** | Captures and C arrays of valid and invalid packets for every message. |

Everything lives in this `validate/` folder. nanopb's own files are untouched (the
tests check it), so [upgrading nanopb](docs/upgrading-nanopb.md) is a plain merge.

**Contents**

1. [Install](#1-install)
2. [Install the Wireshark tools](#2-install-the-wireshark-tools)
3. [Quick start](#3-quick-start)
4. [Commands](#4-commands)
5. [Using the generated C](#5-using-the-generated-c)
6. [Build systems](#6-build-systems)
7. [Tests](#7-tests)
8. [Protos from buf (protovalidate)](#8-protos-from-buf-protovalidate)
9. [Upgrading nanopb](#9-upgrading-nanopb)
10. [Layout](#10-layout)
11. [More documentation](#11-more-documentation)

<a name="1-install"></a>
## 1. Install

Python 3.8 or newer, with nanopb's generator packages:

    python -m pip install protobuf grpcio-tools

Run the tool in either of these two ways (the same tool):

    cd validate
    python -m nanopb_validate --help          # from validate/
    python validate/nanopb_validate --help    # from the repository root

On Windows, `python3` is often only the Microsoft Store stub: use `python` (check with
`python --version`).

<a name="2-install-the-wireshark-tools"></a>
## 2. Install the Wireshark tools

**You need** Wireshark 3.6 or newer **built with Lua**: Help > About Wireshark must say
"with Lua". Tested with 3.6.7. (Rocky 9's own `wireshark` 3.4.10 has no Lua and does not
work.)

**Install** once, with the Python from step 1, from the repository root:

    python validate/nanopb_validate wireshark install --protos-root path/to/protos

Then restart Wireshark, or press **Ctrl+Shift+L** (Analyze > Reload Lua Plugins).
Without `--protos-root`, choose the folder later in **Tools > nanopb > Set protos
directory**.

**All options.** Every option is saved and pre-fills the matching field of the
Tools > nanopb dialogs; you can change each of them there later. `--optimize` is the
exception: it is used only when you give it, so an install without `--optimize` turns it
off again.

| Option | What it does | Example |
|---|---|---|
| `--protos-root DIR` | the folder with one subfolder per protocol; loaded now and used by every menu | `--protos-root C:\work\protos` |
| `--plugins-dir DIR` | install into this folder instead of your personal Lua plugins folder | `--plugins-dir D:\ws\plugins` |
| `--dev` | run this checkout instead of an installed copy (for editing the tool itself) | `--dev` |
| `--include-prefix DIR` | Generate C: include nanopb headers as `<DIR/pb.h>` | `--include-prefix NanoPB` |
| `--header-dir DIR` | Generate C: generated files include each other as `"DIR/<file>"` (`{unit}` = protocol folder) | `--header-dir "filter/{unit}"` |
| `--c-include FILES` | optional. Generate C: `#include` these first in every generated `.c`, before the `#ifdef` (space separated) | `--c-include filter_source_include.h` |
| `--h-include FILES` | optional. Generate C: `#include` these first in every generated `.h` (space separated) | `--h-include project_types.h` |
| `--compile-if NAMES` | Generate C: wrap every generated `.c` in `#ifdef NAME ... #endif` (space separated: all must be defined); the `.h` files are not wrapped | `--compile-if CONFIG_COMPILE_FILTER` |
| `--optimize LEVEL` | optional. Generate C: `#pragma GCC optimize` in every generated `.c`; only when given (not kept from an earlier install) | `--optimize O2` |
| `--any-value-size BYTES` | Generate C and packets: size of `google.protobuf.Any.value` (0 = computed) | `--any-value-size 2048` |
| `--packet-sizes LIST` | Generate test packets: extra packets per size range | `--packet-sizes small,medium,large,fragmented` |

**Everything in one line** (a project that keeps nanopb in `NanoPB/` and its filters in
`filter/<protocol>/`):

    python validate/nanopb_validate wireshark install --protos-root path/to/protos \
        --include-prefix NanoPB --header-dir "filter/{unit}" \
        --c-include filter_source_include.h --compile-if CONFIG_COMPILE_FILTER \
        --optimize O2 --packet-sizes small,medium,large,fragmented

Leave out `--optimize O2` and the generated `.c` files get no `#pragma` (your build's
flags decide); leave out `--c-include` / `--h-include` and nothing extra is included.

**Where it goes.** The personal Lua plugins folder (Help > About Wireshark > Folders):
`%APPDATA%\Wireshark\plugins` on Windows, `~/.local/lib/wireshark/plugins` on Linux.

| Installed | Purpose |
|---|---|
| `nanopb_studio.lua` | the **Tools > nanopb** menu |
| `nanopb_any_dissector.lua` | the dissector |
| `nanopb/project/` | a private copy of the generator, the runtime and the tool, so the plugins never depend on where this checkout is |
| `nanopb/studio_config.luadata` | the Python to use, your directories, the options above and the port map |

**Check that it worked.**

- **Tools > nanopb** has five items: Set protos directory, Generate C, Generate test
  packets, Add nanopb rules to buf protos, About.
- The filter toolbar has **nanopb Passed**, **nanopb Dropped** and **nanopb Warnings**.
- **Tools > nanopb > About** shows the plugins folder, the Python and the project copy.

**Update** after pulling a new version: run the same `wireshark install` again (your
settings are kept). **Uninstall:** close Wireshark and delete `nanopb_studio.lua`,
`nanopb_any_dissector.lua` and the `nanopb/` folder from the plugins folder.

Step-by-step first run: [docs/wireshark.md](docs/wireshark.md). Every menu, field and
file: [docs/wireshark-reference.md](docs/wireshark-reference.md).

<a name="3-quick-start"></a>
## 3. Quick start

From `validate/`:

    python -m nanopb_validate check   path/to/protos              # syntax, rules, storage, filters
    python -m nanopb_validate gen     path/to/protos --out out    # C per protocol
    python -m nanopb_validate packets path/to/protos --out out    # test capture + C arrays

To try it first, use the example protos: `examples/stress/protos`.

**The protos folder** has one folder per protocol:

    protos/
      camera/            -> camera.pb.c/.h + camera_validate.c/.h
        camera.proto
        camera.options
      gps/
        messages/gps.proto
        enums/gps_enums.proto

A protocol's `.proto` files may sit in folders of their own (`messages/`, `enums/`). Its
imports may be relative to the importing file, to the protocol folder or to the protos
folder.

<a name="4-commands"></a>
## 4. Commands

Every command takes `--help`.

| Command | What it does |
|---|---|
| `check PROTOS_DIR` | Compiles every protocol and reports **errors** (syntax, imports, rules the generator cannot honour, fields without `max_size`/`max_count`) and **warnings** (messages needing `PB_FIELD_32BIT`, filters that cannot be built). Exit 1 on errors. |
| `gen PROTOS_DIR --out DIR` | Per protocol: one merged `<p>.pb.c/.h` (messages, descriptors, packet filters) and `<p>_validate.c/.h`. Options below. |
| `gen FILE.proto ...` | Per file, like nanopb: `<f>.pb.c/.h` and `<f>_validate.c/.h`. `--filter pkg.Msg` adds a filter; `--nanopb-opt` passes nanopb options to both generators. |
| `packets PROTOS_DIR --out DIR` | A capture of PASSED and DROPPED packets of every message, plus each packet as a C array and hex. Also updates the dissector. |
| `wireshark install` | Installs the Wireshark tools ([section 2](#2-install-the-wireshark-tools)). |
| `wireshark load` / `refresh` | Loads a protos folder into the dissector now / rebuilds it if protos changed (the dissector runs `refresh` at startup). |
| `wireshark buf-append PROJECT` | Adds our rules next to `buf.validate` rules ([section 8](#8-protos-from-buf-protovalidate)). |
| `test [--py] [--c] [--perf] [--security]` | Runs the tests ([section 7](#7-tests)). |

Folder commands print a JSON result (the Wireshark plugins read it) ending in
`__EXIT__=<status>`.

**`gen` options**

| Option | What it does |
|---|---|
| `--with-runtime` | also copy the C runtime next to the generated files (once to `<out>/common/` for several protocols) |
| `--filter-name NAME` | name the filter `NAME_udp` / `NAME_tcp` (default `{unit}` = protocol folder) |
| `--include-prefix NanoPB` | `#include <NanoPB/pb.h>` (the runtime then goes to `<out>/<p>/NanoPB/`) |
| `--header-dir "filter/{unit}"` | generated files include each other as `"filter/camera/camera_validate.h"` |
| `--c-include FILE` | optional: `#include "FILE"` at the top of every generated `.c`, before the `#ifdef` |
| `--h-include FILE` | optional: `#include "FILE"` at the top of every generated `.h` |
| `--compile-if NAME` | wrap every generated `.c` in `#ifdef NAME ... #endif` (the `.h` files are not wrapped) |
| `--optimize O2` | `#pragma GCC optimize` in every generated `.c` |
| `--any-value-size N` | size of `google.protobuf.Any.value` (default: computed) |
| `--allow-callbacks` | allow fields without a size (`pb_callback_t`); default: an error |
| `--author "Name"` | `@author` in the Doxygen header of every file |
| `--unit a,b` | only these protocols |
| `-I DIR` | extra import folder |

**`packets` options**

| Option | What it does |
|---|---|
| `--sizes small,medium,large,fragmented` | per message, one valid packet of 100-256, 400-800, 900-1470 bytes and more than one MTU (or `MIN-MAX`) |
| `--mtu 1500` | bigger packets are written as IPv4 fragments, which Wireshark reassembles |
| `--all-messages` | packets of every message (default: only messages of files no other file of the protocol imports) |
| `--valid N` / `--max-invalid N` | valid packets per message (2) / invalid ones at most (40) |
| `--seed N`, `--format pcap` | random seed; pcap instead of pcapng |
| `--no-install` | do not touch the Wireshark plugins folder |

<a name="5-using-the-generated-c"></a>
## 5. Using the generated C

Compile the generated files with nanopb's runtime (`pb_encode.c`, `pb_decode.c`,
`pb_common.c`) and `runtime/pb_validate.c`, with `-I` for the nanopb root and
`validate/runtime`. C99 is required.

```c
#define PB_VALIDATE_FILTER_LOG(...) printf(__VA_ARGS__)   /* optional: see drops */
#include "fleet.pb.h"

if (fleet_udp(NULL, data, size) != 0)
    return;                     /* dropped; the log says why */
```

Every drop is logged as `[decode]` (not a message of the protocol) or `[validation]` (a
rule failed), with the generated file and line. With a `(ctx, message)` logger
(`PB_VALIDATE_FILTER_LOG_CTX`) the next lines say why: in a release build the field and
the line of the failed check, in a `PB_VALIDATE_DEBUG` build every detail:

    fleet: drop: [validation] fleet.cmd.Move validation failed (fleet.pb.c:412)
    [validation] fleet.cmd.Move validation failed: target.speed (fleet_validate.c:88)
    [validation] fleet.cmd.Move validation failed: target.speed uint32.lte: Value must be <= 100 (got 250) (fleet_validate.c:88)   <- debug

Good to know:

- **Static storage only.** No callbacks, no malloc: `gen` refuses a field without a
  `max_size` / `max_count` and names it.
- **Same checkout.** Use `pb_validate.c/.h` from the same checkout as the generator.
- **Same settings everywhere.** `PB_FIELD_32BIT`, `PB_VALIDATE_*` and other `PB_*`
  switches must be the same for every file, nanopb's included. A mismatch fails to link.
- **Optimize.** Compile the generated `.c` files of release builds with `-O2` (or
  `gen --optimize O2`, skipped in `PB_VALIDATE_DEBUG` builds): `-O0` is 2-7x slower.
- **Debug builds.** Build the library and your code with `PB_VALIDATE_DEBUG` (and without
  `PB_NO_ERRMSG`) for detailed logs; keep your debug flags (`-O0 -g3`).
- **Several protocols, one program.** Each gets its own prefix, so they never clash.

Logging with your own context, `google.protobuf.Any` sizes, fitting the files into your
tree, and every switch: **[docs/generated-c.md](docs/generated-c.md)**.

<a name="6-build-systems"></a>
## 6. Build systems

| Build | How |
|---|---|
| **CMake 3.14+** (`pb_validate` inside nanopb's library) | `cmake -S validate -B build && cmake --build build && cmake --install build`. Builds nanopb with its own `CMakeLists.txt` unchanged and adds `pb_validate.c` to `libprotobuf-nanopb`. Use it as nanopb: `find_package(nanopb)`, link `nanopb::protobuf-nanopb-static`. Tested with CMake 3.18. |
| **CMake 3.19+**, from nanopb's root | `cmake -S . -B build -DCMAKE_PROJECT_INCLUDE=validate/extra/nanopb_validate_hook.cmake`: the same result. Stops with a clear message on CMake 3.18 and older. |
| **CMake**, separate library | `cmake -S validate -B build -DNANOPB_VALIDATE_IN_NANOPB_LIBRARY=OFF`: also a separate `libprotobuf-nanopb-validate` (`find_package(nanopb-validate)`, `nanopb::protobuf-nanopb-validate`). `-DNANOPB_VALIDATE_WITH_NANOPB=OFF` adds only that library to an installed nanopb. |
| **CMake**, generate | `include(validate/extra/NanopbValidate.cmake)` after `find_package(Nanopb)`, then `nanopb_validate_generate(SRCS HDRS a.proto [OPTIONS --filter pkg.Msg])` and link `nanopb_validate`. |
| **make** | `include validate/extra/nanopb_validate.mk` (before nanopb's `extra/nanopb.mk`); `%.proto` builds `.pb.c/.h` and `_validate.c/.h`. |
| **protoc** | `--plugin=protoc-gen-nanopb-validate=validate/nanopb_validate/plugin/protoc-gen-nanopb-validate`, `--nanopb_out` before `--nanopb-validate_out`; see [docs/validation.md](docs/validation.md#with-protoc-directly). |

CMake options for any of the CMake lines:

| Option | What it does |
|---|---|
| `-DNANOPB_VALIDATE_OPTIMIZE=O2` | nanopb's `pb_*.c` and `pb_validate.c` at `-O2` (MSVC `/O2`), as the only `-O`, whatever the build type says. Pass it to Release builds; leave it out of Debug builds so they keep the toolchain's `-O0 -g3`. Compile the generated `.c` files with `gen --optimize O2`. |
| `-DNANOPB_VALIDATE_FIELD_32BIT=ON` | `PB_FIELD_32BIT` for the library and, as a PUBLIC definition, for every project that links it via `find_package(nanopb)` |
| `-DNANOPB_VALIDATE_DEFINES="PB_BUFFER_ONLY;PB_NO_ERRMSG"` | more `PB_*` definitions, PUBLIC as above (Debug, e.g.: `"PB_BUFFER_ONLY;PB_VALIDATE_DEBUG"`). A project that links the `.a` file directly must pass the same `-D`s itself; a mismatch of `PB_FIELD_32BIT`, `PB_VALIDATE_*`, `PB_NO_ERRMSG` or `PB_BUFFER_ONLY` fails to link. |

The CMake files are built and run by `test_cmake_install.py` and `test_build_addons.py`
(skipped where `cmake` is missing); the make file is not exercised by the tests.

<a name="7-tests"></a>
## 7. Tests

    python -m nanopb_validate test --py          # ~2 minutes
    python -m nanopb_validate test --c           # SCons; Windows without MSVC: add TOOLS=mingw CC=... (zig/clang)
    python -m nanopb_validate test --security    # fuzz every filter: guard pages + UBSan
    python -m nanopb_validate test --perf        # budgets: filter <= 1.25 x decode, stack, context size

All four groups, nanopb's own tests included, step by step:
[docs/testing.md](docs/testing.md).

**On GitHub** (CI), `.github/workflows/validate_tests.yml` runs `test --c` and `test --py` on
Linux (Python 3.11 and the newest) for every push and pull request that changes `validate/`,
the runtime or the generator, with `cmake`, `lupa` and `tshark` installed so nothing is skipped.

<a name="8-protos-from-buf-protovalidate"></a>
## 8. Protos from buf (protovalidate)

Protos with `buf.validate` rules? One command adds our rules and nanopb sizes next to
them. buf keeps working, and every buf option, import and comment stays:

    python validate/tools/buf_to_validate.py protos
    python -m nanopb_validate check protos

How it works, its options and the report: [docs/buf-to-validate.md](docs/buf-to-validate.md).

<a name="9-upgrading-nanopb"></a>
## 9. Upgrading nanopb

    git fetch upstream
    git merge upstream/master                      # nanopb files are untouched: no conflicts
    git rev-parse upstream/master > validate/UPSTREAM
    python -m nanopb_validate test

Step by step, offline too, and what to do if a test fails:
[docs/upgrading-nanopb.md](docs/upgrading-nanopb.md).

<a name="10-layout"></a>
## 10. Layout

```
validate/
  README.md            this file
  UPSTREAM             the nanopb commit this tree is based on
  runtime/             pb_validate.c/.h, pb_filter_macros.h (C runtime)
  nanopb_validate/     Python package: python -m nanopb_validate
    cli.py             the commands above
    backend.py         engine entry point (command parser) behind cli.py
    protos.py          protocols of a protos directory, nested folders, descriptors
    gen.py             merged C per protocol, PB_FIELD_32BIT hints
    traffic.py         sample messages, captures (pcap/pcapng), C arrays
    wireshark.py       dissector schema, install / load / refresh
    rule_model.py      validate.proto rules -> validation model (per field / message)
    emitters.py        C code per rule type
    validator.py       writes <name>_validate.c/.h from the model
    c_layout.py        generated-C layout (C89 blocks) and #include format
    filters.py         protoc plugin entry: validators + packet filters
    filter_*.py        filter model, options, analyzer (dispatch), C emission
    datagen.py         DataGenerator: valid / invalid sample messages (+ CLI)
    schema.py          descriptors, .options limits, field/message info for datagen
    values.py, containers.py, violations.py, encoding.py   DataGenerator parts
    nanopb_api.py      everything used from nanopb (read-only)
    env.py             paths
    plugin/            protoc-gen-nanopb-validate launchers
    validate_proto/    validate.proto (+ any/timestamp)
  wireshark/           Lua dissector and Tools > nanopb menu
  CMakeLists.txt       cmake -S validate: nanopb + pb_validate, installed
  extra/               CMake and make add-ons, find_package(nanopb-validate) config
  tools/               buf_to_validate.py (standard library only)
  examples/stress/     a full protocol: protos, captures, C round trip
  tests/py/            Python tests (tool, filters, dissector, CLI, security, performance, ...)
  tests/c/             C tests of the runtime and generated code (SCons)
  docs/                the documentation below
```

<a name="11-more-documentation"></a>
## 11. More documentation

| Page | What is in it |
|---|---|
| [docs/wireshark.md](docs/wireshark.md) | Wireshark guide: install and a first run, step by step |
| [docs/wireshark-reference.md](docs/wireshark-reference.md) | every menu, dissector setting and file of the Wireshark tools |
| [docs/generated-c.md](docs/generated-c.md) | compiling and calling the generated C, logging, `Any` sizes, project layout options |
| [docs/validation.md](docs/validation.md) | every rule and option, filters, drop logs, `PB_*` switches |
| [docs/performance.md](docs/performance.md) | measured cost and stack, what each switch costs |
| [docs/any-examples.md](docs/any-examples.md) | `google.protobuf.Any` across many protos: a worked example |
| [docs/buf-to-validate.md](docs/buf-to-validate.md) | converting buf (protovalidate) protos |
| [docs/datagen.md](docs/datagen.md) | the test data generator |
| [docs/testing.md](docs/testing.md) | running all the tests, step by step |
| [docs/upgrading-nanopb.md](docs/upgrading-nanopb.md) | moving to a newer nanopb |
