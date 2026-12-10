#!/usr/bin/env python3
"""Engine behind `python -m nanopb_validate` (cli.py) and the Wireshark plugins.

Everything that touches .proto directories happens here: finding protocols
(units), merging their generated C, test packets and captures, the dissector
schema and installing the plugins. It reuses nanopb's generator read-only and
our validator, filter plugin and data generator. Use cli.py; these engine
commands are what its public commands map to:

  gen-c             <- gen PROTOS_DIR       merged <unit>.pb.c/.h + _validate.c/.h
  gen-packets       <- packets PROTOS_DIR   capture of PASSED and DROPPED packets
  install-studio    <- wireshark install    plugins + project copy, once
  install-dissector <- wireshark load       dissector + schema for a protos dir
  refresh-schema    <- wireshark refresh    rebuild the schema if protos changed
  units             <- wireshark units      protocols and their messages
  pick-units        <- wireshark pick       tick-box window to choose protocols
  buf-append        <- wireshark buf-append add (validate.rules) next to buf.validate
  gen-data, schema     (internal: sample messages, Lua schema)

A "protos root" is a directory whose subdirectories are *units* (protocols):
every subdirectory with .proto files, directly or in folders of its own.

All commands print a JSON result; the last line of output is always
``__EXIT__=<status>`` so that callers without access to the process exit
status (Lua 5.1 io.popen) can detect failures.
"""


import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import env  # noqa: E402
from protos import (BackendError, setup_nanopb)  # noqa: E402
from gen import (cmd_gen_c)  # noqa: E402
from wireshark import (cmd_buf_append, cmd_install_dissector, cmd_install_studio, cmd_pick_units,  # noqa: E402
                       cmd_refresh_schema, cmd_schema, cmd_units)
from traffic import (AUTO_PORT_BASE, DEFAULT_ANY_PORT, DEFAULT_PROTOCOL_PORT, cmd_gen_data, cmd_gen_packets)  # noqa: E402


DEFAULT_NANOPB_ROOT = env.NANOPB_ROOT


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_parser():
    parser = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    parser.add_argument('--nanopb-root', default=DEFAULT_NANOPB_ROOT,
                        help='nanopb checkout to use (default: the one containing this script)')
    sub = parser.add_subparsers(dest='command')
    sub.required = True

    def protos_args(p, unit=False):
        p.add_argument('--protos-root', required=True,
                       help='directory whose subdirectories are units, or the one unit folder itself')
        p.add_argument('-I', '--include', action='append', default=[],
                       help='extra proto include path (repeatable)')
        if unit:
            p.add_argument('--unit', default='', help='comma-separated units (default: all)')

    p = sub.add_parser('units', help='list units and messages')
    protos_args(p)
    p.add_argument('--names-only', action='store_true', help='only list unit names (no proto compile)')
    p.set_defaults(func=cmd_units)

    p = sub.add_parser('gen-c', help='generate merged C code with validation')
    protos_args(p, unit=True)
    p.add_argument('--out', required=True, help='output directory (one subdirectory per unit)')
    p.add_argument('--with-runtime', action='store_true',
                   help='also copy the nanopb runtime (pb*.c/.h, pb_validate.*) next to the generated files')
    # Not copying is the default now; the old flag is still accepted.
    p.add_argument('--no-runtime', action='store_true', help=argparse.SUPPRESS)
    p.add_argument('--no-validate', action='store_true', help='skip validation code')
    p.add_argument('--port-map', default=None,
                   help='messages mapped here get a packet filter (default: unreferenced root messages)')
    p.add_argument('--no-filter', action='store_true', help='do not generate packet filters')
    p.add_argument('--any-value-size', type=int, default=None, metavar='BYTES',
                   help='google.protobuf.Any.value storage (default: the largest maximum encoded size nanopb '
                        'computes for a message of the protocol that holds no Any)')
    p.add_argument('--optimize', metavar='LEVEL', default=None,
                   help='#pragma GCC optimize ("LEVEL") at the top of every generated .c, e.g. O2: GCC then '
                        'optimizes the filter and validators whatever the build flags (ignored by other compilers)')
    p.add_argument('--allow-callbacks', action='store_true',
                   help='generate fields without max_size/max_count as pb_callback_t (default: an error; '
                        'every field must be static storage)')
    p.add_argument('--filter-name', default='{unit}',
                   help='name of the protocol filter; its entry points are <name>_udp and <name>_tcp '
                        '({unit} is the protocol folder, default: {unit})')
    p.add_argument('--author', default=None,
                   help='@author in the Doxygen header of generated files (default: Generated by nanopb validate)')
    p.add_argument('--include-prefix', metavar='DIR', default=None,
                   help='include nanopb runtime headers as <DIR/pb.h> (e.g. NanoPB); with --with-runtime '
                        'the runtime is copied to <out>/<unit>/DIR/. Default <pb.h>')
    p.add_argument('--header-dir', metavar='DIR', default=None,
                   help='folder the generated files include each other from: --header-dir filter/{unit} gives '
                        '#include "filter/camera/camera_validate.h" ({unit} = protocol folder). Default: none')
    p.add_argument('--compile-if', metavar='NAME', action='append', default=None,
                   help='wrap every generated .c in #ifdef NAME ... #endif, so the code compiles only '
                        'when the build defines NAME (e.g. CONFIG_COMPILE_FILTER); the .h files are not '
                        'wrapped; repeat: all must be defined')
    p.add_argument('--c-include', metavar='FILE', action='append', default=None,
                   help='optional: #include "FILE" at the top of every generated .c, before the --compile-if '
                        'gate (e.g. filter_source_include.h, the header that defines CONFIG_COMPILE_FILTER)')
    p.add_argument('--h-include', metavar='FILE', action='append', default=None,
                   help='optional: #include "FILE" at the top of every generated .h (e.g. project_types.h)')
    # Older name of --c-include (it was put in the .h files too).
    p.add_argument('--first-include', metavar='FILE', action='append', default=None, help=argparse.SUPPRESS)
    p.set_defaults(func=cmd_gen_c)

    p = sub.add_parser('gen-data', help='generate encoded sample messages')
    protos_args(p, unit=True)
    p.add_argument('--out', required=True, help='output directory (<out>/<unit>/data)')
    p.add_argument('--messages', default='', help='comma-separated message names (default: all)')
    p.add_argument('--invalid', action='store_true', help='generate data that violates validation rules')
    p.add_argument('--field', action='append', default=None, help='field to violate (with --invalid)')
    p.add_argument('--rule', action='append', default=None, help='rule to violate (with --invalid)')
    p.add_argument('--seed', type=int, default=None, help='random seed (sample i uses seed+i)')
    p.add_argument('--count', type=int, default=1, help='samples per message')
    p.add_argument('--formats', default='bin,c,hex', help='any of bin,c,hex')
    p.add_argument('--all-messages', action='store_true',
                   help='every message; default: only messages of .proto files no other file imports')
    p.set_defaults(func=cmd_gen_data)

    p = sub.add_parser('schema', help='write the dissector schema')
    protos_args(p)
    p.add_argument('--out', required=True, help='schema file to write (.luadata)')
    p.set_defaults(func=cmd_schema)

    p = sub.add_parser('refresh-schema', help='rebuild the dissector schema if the protos changed '
                                               '(run by the dissector at Wireshark start)')
    p.add_argument('--plugins-dir', default=None, help='Wireshark personal Lua plugins folder')
    p.set_defaults(func=cmd_refresh_schema)

    p = sub.add_parser('install-dissector', help='install dissector + schema into a plugins dir')
    protos_args(p)
    p.add_argument('--plugins-dir', default=None, help='default: personal Wireshark plugins folder')
    p.add_argument('--port-map', default=None,
                   help='e.g. "udp:5000=pkg.Envelope,tcp:7000=pkg.Cmd" (default: keep the installed one)')
    p.add_argument('--drop-stale-ports', action='store_true',
                   help='remove port map entries for messages not in these protos instead of failing')
    p.set_defaults(func=cmd_install_dissector)

    p = sub.add_parser('gen-packets', help='one capture with valid (PASSED) and invalid (DROPPED) packets')
    protos_args(p, unit=True)
    p.add_argument('--out', required=True, help='output directory for nanopb_test_packets.{pcapng,json,txt}')
    p.add_argument('--any-value-size', type=int, default=None, metavar='BYTES',
                   help='google.protobuf.Any.value storage, as for gen (default: computed the same way)')
    p.add_argument('--port-map', default='',
                   help='root messages sent on their own port (default: one UDP port per unit root, from %d)'
                   % AUTO_PORT_BASE)
    p.add_argument('--drop-stale-ports', action='store_true',
                   help='remove port map entries for messages not in these protos instead of failing')
    p.add_argument('--mode', choices=('ports', 'protocol'), default='ports',
                   help='ports: roots on their own port, others as Any on --any-port; protocol: every message '
                        'of each protocol (unit) wrapped in an Any on that protocol\'s port (--protocol-port)')
    p.add_argument('--protocol-port', type=int, default=DEFAULT_PROTOCOL_PORT,
                   help='first UDP port in protocol mode, one per protocol (default %d)' % DEFAULT_PROTOCOL_PORT)
    p.add_argument('--any-port', type=int, default=DEFAULT_ANY_PORT,
                   help='UDP port for other messages, wrapped in google.protobuf.Any (default %d)' % DEFAULT_ANY_PORT)
    p.add_argument('--valid', type=int, default=2, help='valid packets per message (default 2)')
    p.add_argument('--sizes', default=None, metavar='LIST',
                   help='also, per message, one valid packet in each size range: small (100-256 bytes), '
                        'medium (400-800), large (900-1470), fragmented (more than one MTU: IPv4 fragments '
                        'in the capture), or MIN-MAX; comma separated, e.g. small,medium,large,fragmented')
    p.add_argument('--mtu', type=int, default=1500,
                   help='IP MTU of the capture (default 1500): bigger UDP datagrams are written as fragments')
    p.add_argument('--max-invalid', type=int, default=40, help='invalid packets per message at most (default 40)')
    p.add_argument('--all-messages', action='store_true',
                   help='packets of every message; default: only messages of .proto files no other file of the '
                        'protocol imports (imported files hold structures carried inside messages)')
    p.add_argument('--seed', type=int, default=1, help='random seed (default 1)')
    p.add_argument('--format', choices=('pcapng', 'pcap'), default='pcapng')
    p.add_argument('--plugins-dir', default=None,
                   help='also install / refresh the dissector and schema here (default: personal plugins folder)')
    p.add_argument('--no-install', action='store_true', help='do not touch the Wireshark plugins folder')
    p.set_defaults(func=cmd_gen_packets)

    p = sub.add_parser('pick-units', help='choose units with tick boxes; prints the chosen ones')
    p.add_argument('--title', default='Choose protocols')
    p.add_argument('--names', required=True, help='comma-separated units')
    p.add_argument('--off', default='', help='comma-separated units that start unticked')
    p.set_defaults(func=cmd_pick_units)

    p = sub.add_parser('buf-append', help='validate/tools/buf_to_validate.py: add (validate.rules) next to '
                                          'buf.validate; its report as the summary')
    p.add_argument('source', help='a folder of .proto files or one .proto file')
    p.add_argument('--out', default=None, help='write the result here (default: in place, only additions)')
    p.add_argument('--backup', action='store_true', help='in place: keep <file>.proto.bak first')
    p.add_argument('--replace', action='store_true', help='replace buf.validate instead of adding (needs --out)')
    p.add_argument('--no-sizes', action='store_true', help='no nanopb sizes from the buf limits')
    p.set_defaults(func=cmd_buf_append)

    p = sub.add_parser('install-studio', help='install nanopb_studio.lua into a plugins dir')
    p.add_argument('--plugins-dir', default=None, help='default: personal Wireshark plugins folder')
    p.add_argument('--dev', action='store_true',
                   help='run this checkout instead of the copy (edits take effect without reinstalling)')
    p.add_argument('--protos-root', default=None,
                   help='directory with one subfolder per protocol: saved for every menu and loaded now')
    p.add_argument('--include-prefix', default=None, metavar='DIR',
                   help='Generate C includes nanopb headers as <DIR/pb.h> (e.g. NanoPB); saved for the menu')
    p.add_argument('--header-dir', default=None, metavar='DIR',
                   help='Generate C: generated files include each other as "DIR/<file>" (filter/{unit}); saved')
    p.add_argument('--compile-if', default=None, metavar='NAMES',
                   help='Generate C: wrap every .c in #ifdef NAME ... #endif (space separated: all); saved')
    p.add_argument('--c-include', default=None, metavar='FILES',
                   help='Generate C, optional: #include these (space separated) first in every .c, before the '
                        '#ifdef; saved')
    p.add_argument('--h-include', default=None, metavar='FILES',
                   help='Generate C, optional: #include these (space separated) first in every .h; saved')
    p.add_argument('--first-include', default=None, metavar='FILES', help=argparse.SUPPRESS)
    p.add_argument('--any-value-size', type=int, default=None, metavar='BYTES',
                   help='Generate C and packets: google.protobuf.Any.value bytes (0 = computed); saved')
    p.add_argument('--optimize', default=None, metavar='LEVEL',
                   help='Generate C: #pragma GCC optimize (e.g. O2) in every generated .c; only when given: '
                        'an install without --optimize clears it')
    p.add_argument('--packet-sizes', default=None, metavar='LIST',
                   help='Generate packets: --sizes for the test packets (small,medium,large,fragmented); saved')
    p.set_defaults(func=cmd_install_studio)
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    status = 1
    try:
        args.nanopb_root = os.path.abspath(args.nanopb_root)
        setup_nanopb(args.nanopb_root)
        if hasattr(args, 'include'):
            args.protos_root = os.path.abspath(args.protos_root)
            args.include = [os.path.abspath(p) for p in args.include]
        if getattr(args, 'count', 1) < 1:
            raise BackendError('--count must be at least 1')
        result = args.func(args)
        print(json.dumps(result, indent=2))
        status = 0
    except BackendError as exc:
        sys.stderr.write('error: %s\n' % exc)
    except Exception as exc:  # report anything else without a bare traceback in the GUI
        import traceback
        traceback.print_exc()
        sys.stderr.write('error: %s\n' % exc)
    sys.stderr.flush()
    sys.stdout.flush()
    print('__EXIT__=%d' % status)
    return status


if __name__ == '__main__':
    sys.exit(main())
