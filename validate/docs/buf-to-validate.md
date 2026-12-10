# Protos from buf (protovalidate)

Your protos already have `buf.validate` rules? `validate/tools/buf_to_validate.py`
adds the matching nanopb-validate rules and nanopb sizes next to them, so the same
files work for buf **and** for this tool.

**Contents**

- [How it works](#how-it-works)
- [Options](#options)
- [Files that are never a protocol](#files-that-are-never-a-protocol)

In Wireshark the same conversion is **Tools > nanopb > Add nanopb rules to buf
protos...**; on the command line it is also `python -m nanopb_validate wireshark buf-append`.

<a name="how-it-works"></a>
## How it works

`validate/tools/buf_to_validate.py` (one file, standard library only) adds our rules to a buf
project **in place**: it only adds, so the same `.proto` files keep working for buf and work
for this tool. buf's `validate.proto`, every buf option and import, every comment and every
other file stay exactly as they are.

1. **Start from the project buf builds.** One folder per protocol; protovalidate's
   `buf/validate/validate.proto` may be in the project (usually
   `protos/buf/validate/validate.proto`, imported as `"buf/validate/validate.proto"`) or come
   from your buf setup.

       protos/
         buf/validate/validate.proto      protovalidate (optional here)
         fleet/fleet.proto                import "buf/validate/validate.proto";
         fleet/fleet.options              optional nanopb sizes

2. **Add our rules:**

       python validate/tools/buf_to_validate.py protos

   For every field with `(buf.validate.field)` rules it adds, after the buf options:
   - the `(validate.rules)` equivalents;
   - nanopb sizes from the buf limits, so the field is static storage instead of
     `pb_callback_t`: strings get `(nanopb).max_length` = the longest string (`max_len`, also
     from `len`, `const`, `in`, `email`, `ipv4`, ...; nanopb adds the NUL), bytes get
     `(nanopb).max_size` = `max_len`, repeated fields get `(nanopb).max_count` = `max_items` (and
     their items a `max_length` / `max_size`), maps get `max_count` = `max_pairs`. A size already
     set inline (`max_size` or `max_length`), in the `.options` file or file-wide is never
     changed. A field whose rules give no upper limit (a string with only `min_len`, a repeated
     field with only `min_items`, ...) is listed in the report: give it a size in the `.options`
     file, e.g. `pkg.Msg.name max_length:32`.

   And to the project, **one copy of each, in one folder**: where one of them already is
   (our rules file under any name, e.g. our `validate.proto`, found by its content;
   `nanopb.proto` the same way), otherwise next to buf's `validate.proto` (the shallowest
   one, if the project holds several), otherwise **at the top of the project**:
   - `validate_rules.proto`, our rules file, when the project has none;
   - `nanopb.proto`, when the project has none and a file uses `(nanopb)` options (never
     added just in case; two copies in one compile define everything twice);
   - the imports of both in every file that uses them, after its existing imports, named
     from the root the file imports buf's from: `import "buf/validate/validate.proto";` gets
     `import "buf/validate/validate_rules.proto";` and `import "buf/validate/nanopb.proto";`
     (without buf's file in the project: `"validate_rules.proto"`, `"nanopb.proto"`).
   - every existing import of our rules file or `nanopb.proto` that does not reach that one
     copy (another copy, a stale path, nanopb's built-in `"nanopb.proto"` when the project
     has its own) is rewritten to it, or removed if the file imports it already; the report
     lists each one ("import moved to the project's one copy").

   Only an import of our rules file counts as one, by its name or its content: an import of
   buf's `validate.proto` or of any other `*validate.proto` does not. A project converted by an
   earlier version imports `buf/validate/nanopb_validate.proto`: that import is switched to
   `validate_rules.proto` (both define the same rules).

   Imports of these three option files are kept in line with what each file uses: a file
   that uses `(buf.validate...)`, `(validate.rules)` or `(nanopb)` options without importing
   their file gets the import, and an import of buf's `validate.proto`, our rules file or
   `nanopb.proto` that the file does not use is removed (protoc would warn "Import ... is
   unused"). Every other import, and any `import public`, stays.

   ```proto
   // before
   string name = 1 [(buf.validate.field).string = {min_len: 1, max_len: 20}];
   // after
   string name = 1 [(buf.validate.field).string = {min_len: 1, max_len: 20}, (validate.rules).string.min_len = 1,
                    (validate.rules).string.max_len = 20, (nanopb).max_length = 20];
   ```

   In an option list over several lines the last option gets the comma that separates it
   from ours (before its comment, which stays on its line), and each added option is a line
   of its own, indented like it:

   ```proto
   repeated uint32 waypoints = 3 [
     (buf.validate.field).repeated.max_items = 8, // at most eight
     (validate.rules).repeated.max_items = 8,
     (nanopb).max_count = 8
   ];
   ```

   The project afterwards. Both rules files sit side by side: buf keeps working, and this
   tool never generates or counts either one.

       protos/
         buf/validate/validate.proto            buf's, unchanged
         buf/validate/validate_rules.proto      added (ours)
         buf/validate/nanopb.proto              added
         fleet/fleet.proto                      rules, sizes and imports added
         fleet/fleet.options                    unchanged

   Running it again changes nothing. `--backup` keeps each file it changes as
   `<file>.proto.bak` first; `--out DIR` writes the result into another folder instead
   (the project untouched).

3. **Read the report.** It lists the files it changed or added, the sizes it added, and
   every buf rule nanopb-validate cannot enforce (CEL, `pattern`, `uri`, message-level and
   oneof rules, ...). Those stay in the file for buf; nothing is converted into something
   that only looks equivalent. `--strict` exits 1 if there are any.

4. **Check and generate** from the project:

       python -m nanopb_validate check protos
       python -m nanopb_validate gen   protos --out out --optimize O2

   If buf's `validate.proto` is not in the project, give its folder (the one that holds
   `buf/validate/validate.proto`) with `-I`: `check protos -I path/to/buf_deps`.
   `check` names every field still without a size; give those a `max_size` / `max_count` in
   the protocol's `.options` file.

<a name="options"></a>
## Options

`--validate-name rules.proto` (our file's name, default `validate_rules.proto`),
`--no-sizes`, `--backup`, `--out DIR`, `--replace` (the old behaviour, only with `--out`:
buf options and import replaced by ours, buf's `validate.proto` not copied). Note that buf's
`string.max_len` counts characters while ours counts bytes, so non-ASCII text hits our limit
first.

<a name="files-that-are-never-a-protocol"></a>
## Files that are never a protocol

Files that only define options are never a protocol and never generated, whatever their
name: `validate.proto`, `nanopb.proto`, everything under `buf/validate/`, and any file that
`extend`s `google.protobuf.*Options`. Files only they import (buf's `duration.proto`) are not
generated either. Before this, a buf `validate.proto` stored under another name or path became
its own "buf" protocol, and `gen` stopped on about 100 `buf_validate_Rule.id: CALLBACK string`
fields.
