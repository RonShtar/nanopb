"""Tests for validate/nanopb_validate/backend.py.

Run: python -m unittest discover -s validate/tests/py -v
Needs: protobuf, grpcio-tools (same as the nanopb generator).
"""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

from helpers import (FIXTURES, PKG_DIR, STRESS_PROTOS, TOOL_DIR, WIRESHARK_INCLUDE, f_bytes, f_varint,
                     option_proto, unit_build,
                     run_backend)

RULES_PROTOS = os.path.join(os.path.dirname(FIXTURES), 'rules')
UNENFORCED_PROTOS = os.path.join(os.path.dirname(FIXTURES), 'rules_unenforced')
STRESS_PORTS = 'udp:5100=fleet.envelope.Envelope,tcp:5101=fleet.telemetry.Frame,udp:5102=fleet.status.Status'


def unwrap_any(data):
    """The value bytes of an encoded google.protobuf.Any."""

    pos, value = 0, b''
    while pos < len(data):
        key = data[pos]
        pos += 1
        length, shift = 0, 0
        while True:
            b = data[pos]
            pos += 1
            length |= (b & 0x7f) << shift
            shift += 7
            if b < 0x80:
                break
        if key == 0x12:
            value = data[pos:pos + length]
        pos += length
    return value


def _bad_body_packet():
    """C bytes of Any{ demo.envelope.Envelope{ body = Any{ type_url demo.envelope.Envelope } } }."""
    url = b'type.googleapis.com/demo.envelope.Envelope'
    inner = b'\x0a' + bytes([len(url)]) + url
    envelope = b'\x12' + bytes([len(inner)]) + inner
    packet = b'\x0a' + bytes([len(url)]) + url + b'\x12' + bytes([len(envelope)]) + envelope
    return ', '.join('0x%02x' % b for b in packet)


BAD_BODY_PACKET = _bad_body_packet()


def find_cc():
    """A C compiler command, or None (gcc/clang/cc on PATH, CC, or pip ziglang)."""

    if os.environ.get('CC'):
        return os.environ['CC'].split()
    for name in ('gcc', 'clang', 'cc'):
        if shutil.which(name):
            return [name]
    try:
        import ziglang  # noqa: F401
        return [sys.executable, '-m', 'ziglang', 'cc']
    except ImportError:
        return None


class BackendTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='nanopb_ws_test_')

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_units(self):
        status, result, _ = run_backend('units', '--protos-root', FIXTURES)
        self.assertEqual(status, 0)
        units = dict((u['unit'], u) for u in result['units'])
        self.assertEqual(sorted(units), ['envelope', 'telemetry'])
        self.assertIn('demo.envelope.Envelope', units['envelope']['messages'])
        self.assertEqual(units['envelope']['dependencies'], ['google/protobuf/any.proto'])
        self.assertIn('demo.common.Header', units['telemetry']['messages'])

    def read(self, *path):
        with open(os.path.join(self.tmp, *path)) as handle:
            return handle.read()

    def test_gen_c_merges_messages_and_validators_per_unit(self):
        status, result, err = run_backend('gen-c', '--protos-root', FIXTURES, '--out', self.tmp)
        self.assertEqual(status, 0, err)
        for unit in ('envelope', 'telemetry'):
            self.assertEqual(sorted(os.listdir(os.path.join(self.tmp, unit))),
                             [unit + '.pb.c', unit + '.pb.h', unit + '_validate.c', unit + '_validate.h'])
            pb_h, pb_c = self.read(unit, unit + '.pb.h'), self.read(unit, unit + '.pb.c')
            validate_h, validate_c = self.read(unit, unit + '_validate.h'), self.read(unit, unit + '_validate.c')

            def quoted(text):
                return re.findall(r'#include\s+"([^"]+)"', text)

            # Only the merged headers are included with quotes; the filter
            # core in .pb.c calls the validators.
            self.assertEqual(quoted(pb_h), [])
            self.assertEqual(quoted(pb_c), [unit + '.pb.h', unit + '_validate.h'])
            self.assertEqual(quoted(validate_h), [unit + '.pb.h'])
            self.assertEqual(quoted(validate_c), [unit + '_validate.h'])
            for header in (pb_h, validate_h):
                self.assertEqual(len(re.findall(r'^\s*#\s*if', header, re.M)),
                                 len(re.findall(r'^\s*#\s*endif', header, re.M)))
            self.assertIn('<pb_validate.h>', validate_h)
            self.assertNotIn('pb_validate', pb_h)
            self.assertNotIn('PB_BIND', validate_c)
            if unit == 'envelope':
                # An Any protocol filter: one static function plus the two entry points.
                self.assertIn('static int %s_check_any(' % unit, pb_c)
                self.assertNotIn('_filter_core(', pb_c)
            else:
                # An entry-point filter (a root message, not wrapped in Any) keeps its core.
                self.assertIn('_filter_core(', pb_c)
            self.assertIn('int %s_udp(' % unit, pb_c)
            for name in ('_filter_core(', '_check_any(', '_udp('):
                self.assertNotIn(name, validate_c)

        header = self.read('envelope', 'envelope.pb.h')
        # Dependency (Any) comes before its user, and storage is static.
        # Imports from outside the protocol folder carry the protocol's prefix.
        self.assertLess(header.index('} envelope_google_protobuf_Any;'), header.index('} demo_envelope_Envelope;'))
        self.assertNotIn('pb_callback_t', header)
        self.assertIn('demo_envelope_Envelope_size', header)
        for symbol in ('PB_BIND(demo_envelope_Envelope', 'PB_BIND(envelope_google_protobuf_Any'):
            self.assertIn(symbol, self.read('envelope', 'envelope.pb.c'))
        # Protocol validators are <protocol>_validate_<message C type>.
        self.assertIn('bool envelope_validate_demo_envelope_Envelope(', self.read('envelope', 'envelope_validate.c'))

    def schema_messages(self, root):
        from backend import DEFAULT_NANOPB_ROOT
        from protos import setup_nanopb
        from wireshark import write_schema
        setup_nanopb(DEFAULT_NANOPB_ROOT)
        return write_schema(root, [], os.path.join(self.tmp, 'schema.luadata'))

    def test_schema_exports_rules(self):
        from wireshark import int64_key
        messages = self.schema_messages(RULES_PROTOS)

        def field(msg, name):
            return next(f for f in messages['rules.' + msg]['fields'].values() if f['name'] == name)

        def rules(msg, name):
            return dict((r['id'], r) for r in field(msg, name)['rules'])

        self.assertEqual(rules('Numbers', 'i64')['int64.gte']['key'], int64_key(-5000000000, True))
        self.assertEqual(rules('Numbers', 'u64')['uint64.lte']['key'], '7ce66c50e2840000')
        self.assertEqual(rules('Numbers', 's64')['sint64.not_in']['keys'], ['7fffffffffffffff'])
        # float constants are float32 values, as C compares them.
        self.assertEqual(rules('Numbers', 'ratio')['float.lte']['v'], 0.10000000149011612)
        self.assertEqual(rules('Numbers', 'flag')['bool.const']['v'], False)
        self.assertEqual(rules('Strings', 'magic')['bytes.const']['v'], b'\xca\xfe')
        self.assertEqual(rules('Lists', 'nums')['repeated.items']['items'],
                         [{'id': 'int32.gte', 'kind': 'GTE', 'v': 0}])
        self.assertEqual(rules('Lists', 'nums')['repeated.max_items']['v'], 4)

        self.assertEqual(field('Numbers', 'i32')['presence'], 'implicit')
        self.assertEqual(field('Envelope', 'opt')['presence'], 'explicit')
        self.assertEqual(field('Envelope', 'inner')['presence'], 'explicit')
        self.assertEqual((field('Envelope', 'small')['presence'], field('Envelope', 'small')['oneof']),
                         ('oneof', 'body'))
        self.assertEqual((field('Lists', 'nums')['presence'], field('Lists', 'nums')['max_count']),
                         ('repeated', 4))
        self.assertEqual(field('Strings', 'name')['max_size'], 15)  # max_size 16 includes the NUL
        self.assertEqual(field('Strings', 'name')['storage'], 'static')

        with open(os.path.join(self.tmp, 'schema.luadata')) as handle:
            text = handle.read()
        self.assertIn('v = "\\202\\254"', text)  # 0xca 0xfe as Lua decimal escapes
        self.assertIn('key = "7ce66c50e2840000"', text)

    def test_schema_unsupported_rules(self):
        messages = self.schema_messages(UNENFORCED_PROTOS)
        form = messages['unenforced.Form']
        by_name = dict((f['name'], f) for f in form['fields'].values())
        name_rules = [(r['id'], r['kind']) for r in by_name['name']['rules']]
        # pattern is not checked, min_len on the same field still is.
        self.assertEqual(sorted(name_rules), [('string.min_len', 'MIN_LEN'), ('string.pattern', 'UNSUPPORTED')])
        self.assertEqual([(r['id'], r['kind']) for r in by_name['phone']['rules']],
                         [('oneof_required', 'UNSUPPORTED')])
        self.assertEqual([(r['id'], r['kind']) for r in by_name['extra']['rules']],
                         [('map.no_sparse', 'UNSUPPORTED')])
        self.assertEqual(form['message_rules'], [{'id': 'message.requires', 'kind': 'UNSUPPORTED',
                                                  'fields': ['name']}])

    def gen_packets(self, root, *extra):
        out = os.path.join(self.tmp, 'packets')
        status, result, err = run_backend('gen-packets', '--protos-root', root, '--out', out,
                                          '--plugins-dir', os.path.join(self.tmp, 'plugins'), *extra)
        self.assertEqual(status, 0, err)
        with open(result['manifest']) as handle:
            return result, json.load(handle)

    def test_gen_packets_capture_and_manifest(self):
        from traffic import read_capture
        result, manifest = self.gen_packets(FIXTURES)
        self.assertTrue(result['pcap'].endswith('.pcapng'))
        self.assertGreater(result['passed'], 0)
        self.assertGreater(result['dropped'], 0)
        self.assertEqual(result['passed'] + result['dropped'], len(manifest['packets']))
        # roots on their own port, everything else as Any on the (explicitly mapped) Any port
        self.assertIn('udp:15000=demo.envelope.Envelope', manifest['port_map'])
        self.assertIn('udp:15999=google.protobuf.Any', manifest['port_map'])
        packets = read_capture(result['pcap'])
        self.assertEqual(len(packets), len(manifest['packets']))
        for pkt, entry in zip(packets, manifest['packets']):
            self.assertEqual(pkt.payload.hex(), entry['hex'])
            self.assertEqual(pkt.port, entry['port'])
            self.assertTrue(pkt.comment.startswith('expect=%s msg=%s' % (entry['expect'].upper(), entry['message'])))
            if entry['expect'] == 'dropped':
                self.assertIn('field=%s rule=%s' % (entry['violate']['field'], entry['violate']['rule']), pkt.comment)
        wrapped = [e for e in manifest['packets'] if e['any_wrapped']]
        self.assertTrue(wrapped and all(e['port'] == 15999 for e in wrapped))
        self.assertTrue(os.path.isfile(os.path.join(self.tmp, 'plugins', 'nanopb', 'schema.luadata')))

    def test_gen_packets_only_messages_of_unimported_files(self):
        """Packets are made of the messages of files no other file of the protocol imports:
        envelope.proto imports payloads.proto, so Command and Ping travel inside an Envelope
        and get no packets of their own; --all-messages brings them back."""
        for extra in ([], ['--mode', 'protocol']):
            _, manifest = self.gen_packets(FIXTURES, *extra)
            sent = set(e['message'] for e in manifest['packets'])
            self.assertIn('demo.envelope.Envelope', sent)
            self.assertIn('demo.telemetry.Telemetry', sent)
            self.assertFalse(sent & {'demo.payloads.Command', 'demo.payloads.Ping'}, sent)
        _, manifest = self.gen_packets(FIXTURES, '--all-messages')
        sent = set(e['message'] for e in manifest['packets'])
        self.assertIn('demo.payloads.Command', sent)
        self.assertIn('demo.payloads.Ping', sent)

    def test_gen_packets_reports_schema_changes(self):
        first, _ = self.gen_packets(FIXTURES)
        second, _ = self.gen_packets(FIXTURES)
        self.assertTrue(first['schema_changed'])
        self.assertFalse(second['schema_changed'])

    def test_gen_packets_pcap_format_and_no_install(self):
        from traffic import read_capture
        out = os.path.join(self.tmp, 'packets')
        status, result, err = run_backend('gen-packets', '--protos-root', FIXTURES, '--unit', 'telemetry',
                                          '--out', out, '--no-install', '--format', 'pcap', '--valid', '1')
        self.assertEqual(status, 0, err)
        self.assertTrue(result['pcap'].endswith('.pcap'))
        self.assertEqual(len(read_capture(result['pcap'])), result['passed'] + result['dropped'])
        self.assertNotIn('installed', result)

    @unittest.skipIf(find_cc() is None, 'no C compiler (gcc/clang/cc, CC, or pip install ziglang)')
    def test_gen_packets_verdicts_match_c_validator(self):
        """Every expected verdict is what pb_decode + pb_validate in C decide."""

        for root in (RULES_PROTOS, FIXTURES, STRESS_PROTOS):
            with self.subTest(root=os.path.basename(os.path.dirname(root)) + '/' + os.path.basename(root)):
                shutil.rmtree(os.path.join(self.tmp, 'packets'), ignore_errors=True)
                _, manifest = self.gen_packets(root)
                self.check_with_c(root, manifest)

    def check_with_c(self, root, manifest):
        from protos import c_identifier
        by_unit = {}
        for entry in manifest['packets']:
            by_unit.setdefault(entry['unit'], []).append(entry)
        for unit, entries in by_unit.items():
            out = os.path.join(self.tmp, 'c_' + unit)
            status, result, err = run_backend('gen-c', '--protos-root', root, '--unit', unit, '--out', out,
                                              '--no-filter', '--with-runtime')
            self.assertEqual(status, 0, err)
            unit_dir = os.path.join(out, unit)
            with open(os.path.join(unit_dir, unit + '_validate.h')) as handle:
                header = handle.read()
            lines = ['#include <stdio.h>', '#include <string.h>', '#include <pb_decode.h>',
                     '#include "%s_validate.h"' % unit, '']
            checks = []
            for entry in entries:
                data = bytes.fromhex(entry['hex'])
                msg = entry['message']
                if entry['any_wrapped']:
                    data = unwrap_any(data)
                ctype = c_identifier(msg.replace('.', '_'))
                vname = '%s_validate_%s' % (unit, ctype[len(unit) + 1:] if ctype.startswith(unit + '_') else ctype)
                validate = ('%s(&m, &v)' % vname) if ('bool %s(' % vname) in header else 'true'
                name = 'frame_%d' % entry['frame']
                lines += ['static const pb_byte_t %s_data[] = {%s};' % (name, ', '.join(str(b) for b in data) or '0'),
                          'static int %s(void) {' % name,
                          '    static %s m;' % ctype,
                          '    pb_violations_t v;',
                          '    pb_istream_t s = pb_istream_from_buffer(%s_data, %d);' % (name, len(data)),
                          '    memset(&m, 0, sizeof(m));',
                          '    if (!pb_decode(&s, %s_fields, &m)) return 0;' % ctype,
                          '    pb_violations_init(&v);',
                          '    return %s;' % validate, '}']
                checks.append('    printf("%%d %%d\\n", %d, %s());' % (entry['frame'], name))
            lines += ['int main(void) {'] + checks + ['    return 0;', '}', '']
            main = os.path.join(unit_dir, 'main_check.c')
            with open(main, 'w') as handle:
                handle.write('\n'.join(lines))
            exe = os.path.join(unit_dir, 'check.exe')
            sources = [os.path.join(unit_dir, f) for f in os.listdir(unit_dir) if f.endswith('.c')]
            # Built with the smallest validation buffers gen-c recommends: they
            # must not change any verdict.
            defines = ['-D%s=%d' % kv for kv in sorted(result['units'][0]['recommended_defines'].items())]
            build = subprocess.run(find_cc() + ['-std=c99', '-I', unit_dir] + defines + ['-o', exe] + sources,
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
            self.assertEqual(build.returncode, 0, build.stdout[-3000:])
            run = subprocess.run([exe], stdout=subprocess.PIPE, universal_newlines=True)
            verdicts = dict((int(a), b == '1') for a, b in (line.split() for line in run.stdout.splitlines()))
            for entry in entries:
                self.assertEqual('passed' if verdicts[entry['frame']] else 'dropped', entry['expect'],
                                 '%s frame %d %s %s' % (unit, entry['frame'], entry['message'], entry['violate']))

    def test_every_rule_from_both_sides_and_pcap_per_protocol(self):
        """Each rule with a DROPPED packet also has a PASSED one at its limit, and every
        protocol's packets/pcap/ holds its packets (all, passed, dropped)."""
        result, manifest = self.gen_packets(FIXTURES, '--mode', 'protocol')
        dropped = set((e['message'], e['violate']['field'], e['violate']['rule'])
                      for e in manifest['packets'] if e['violate'])
        edges = set((e['message'], e['edge']['field'], e['edge']['rule'])
                    for e in manifest['packets'] if e.get('edge'))
        self.assertTrue(dropped)
        self.assertEqual(dropped - edges, set())
        for e in manifest['packets']:
            if e.get('edge'):
                self.assertEqual(e['expect'], 'passed')
        with open(result['summary_file']) as handle:
            self.assertIn('Rule coverage:', handle.read())
        from traffic import read_capture
        for unit in set(e['unit'] for e in manifest['packets']):
            pcap_dir = os.path.join(self.tmp, 'packets', unit, 'packets', 'pcap')
            mine = [e for e in manifest['packets'] if e['unit'] == unit]
            for kind in ('all', 'passed', 'dropped'):
                path = os.path.join(pcap_dir, '%s_%s.pcapng' % (unit, kind))
                want = [e['hex'] for e in mine if kind in ('all', e['expect'])]
                self.assertEqual([p.payload.hex() for p in read_capture(path)], want, path)

    def test_protocol_packets_files_and_schema(self):
        result, manifest = self.gen_packets(FIXTURES, '--mode', 'protocol')
        self.assertEqual(manifest['protocol_ports'], ['udp:16000=envelope', 'udp:16001=telemetry'])
        for entry in manifest['packets']:
            port = {'envelope': 16000, 'telemetry': 16001}[entry['unit']]
            # telemetry never uses Any and has one root message: it is sent as it is.
            self.assertEqual((entry['port'], entry['any_wrapped']), (port, entry['unit'] != 'telemetry'))
            arrays, hexfile, unit_pcap = entry['files']
            packets_dir = os.path.join(self.tmp, 'packets', entry['unit'], 'packets')
            self.assertEqual(unit_pcap, os.path.join(packets_dir, 'pcap', '%s_all.pcapng' % entry['unit']))
            self.assertEqual(arrays, os.path.join(packets_dir, 'c_arrays', 'c_arrays_%s.txt' % entry['expect']))
            self.assertEqual(hexfile, os.path.join(packets_dir, 'raw_data', '%s_%s.txt'
                                                   % (entry['message'].replace('.', '_'), entry['expect'])))
            with open(hexfile) as handle:
                self.assertIn(entry['hex'], handle.read().split())
            with open(arrays) as handle:
                self.assertIn('packet_%03d_%s_%s[%d]' % (entry['frame'], entry['message'].replace('.', '_'),
                                                        entry['expect'], entry['size']), handle.read())
        for unit in ('envelope', 'telemetry'):
            raw = os.listdir(os.path.join(self.tmp, 'packets', unit, 'packets', 'raw_data'))
            for name in raw:
                other = name.replace('_passed.txt', '_dropped.txt') if name.endswith('_passed.txt') \
                    else name.replace('_dropped.txt', '_passed.txt')
                self.assertIn(other, raw, 'every message has a passed and a dropped file')
        with open(os.path.join(self.tmp, 'plugins', 'nanopb', 'schema.luadata')) as handle:
            schema = handle.read()
        self.assertRegex(schema, r'protocols = \{\n    \["envelope"\] = \{[^}]*"demo\.envelope\.Envelope"')
        with open(os.path.join(self.tmp, 'plugins', 'nanopb', 'ports.luadata')) as handle:
            self.assertIn('{ transport = "udp", port = 16000, protocol = "envelope" }', handle.read())
        # install-dissector keeps the protocol port Generate test packets mapped.
        status, result, err = run_backend('install-dissector', '--protos-root', FIXTURES, '--plugins-dir',
                                          os.path.join(self.tmp, 'plugins'), '--port-map', '')
        self.assertEqual(status, 0, err)
        self.assertEqual(result['decode_as'], ['ENVELOPE', 'TELEMETRY'])
        self.assertIn('Loaded 2 protocol(s)', result['summary'])
        # Without --port-map the installed one is kept.
        status, result, err = run_backend('install-dissector', '--protos-root', FIXTURES, '--plugins-dir',
                                          os.path.join(self.tmp, 'plugins'), '--port-map', 'udp:5000=demo.envelope.Envelope')
        self.assertEqual(status, 0, err)
        status, result, err = run_backend('install-dissector', '--protos-root', FIXTURES, '--plugins-dir',
                                          os.path.join(self.tmp, 'plugins'))
        self.assertEqual(status, 0, err)
        self.assertIn('udp:5000=demo.envelope.Envelope', result['ports'])
        self.assertIn('udp:16000=<protocol envelope>', result['ports'])

    @unittest.skipIf(find_cc() is None, 'no C compiler (gcc/clang/cc, CC, or pip install ziglang)')
    def test_protocol_packets_match_c_protocol_filter(self):
        """Protocol mode: every packet's .h array through <unit>_udp gives the manifest verdict."""

        for root in (RULES_PROTOS, FIXTURES, STRESS_PROTOS):
            with self.subTest(root=os.path.basename(os.path.dirname(root)) + '/' + os.path.basename(root)):
                shutil.rmtree(os.path.join(self.tmp, 'packets'), ignore_errors=True)
                _, manifest = self.gen_packets(root, '--mode', 'protocol')
                self.check_with_protocol_filter(root, manifest)

    def test_protocol_without_any_gets_one_filter(self):
        """A protocol that never uses Any and has several root messages still gets one
        <protocol>_udp/_tcp that switches on the Any type_url (its packets are Anys, as in
        `packets` and the dissector), not one filter per message."""

        root = os.path.join(self.tmp, 'noany')
        os.makedirs(os.path.join(root, 'robot'))
        with open(os.path.join(root, 'robot', 'robot.proto'), 'w') as handle:
            handle.write('syntax = "proto3";\npackage robot;\nimport "validate.proto";\n'
                         'message Move { uint32 speed = 1 [(validate.rules).uint32.lte = 9]; }\n'
                         'message Stop { uint32 code = 1 [(validate.rules).uint32.gte = 1, '
                         '(validate.rules).uint32.lte = 3]; }\n')
        out = os.path.join(self.tmp, 'noany_gen')
        status, result, err = run_backend('gen-c', '--protos-root', root, '--out', out)
        self.assertEqual(status, 0, err)
        self.assertEqual(result['units'][0]['protocol_filter'], 'robot_udp')
        self.assertEqual(result['units'][0]['filters'], [])
        with open(os.path.join(out, 'robot', 'robot.pb.h')) as handle:
            header = handle.read()
        self.assertEqual(re.findall(r'^int (\w+)\(void \*ctx', header, re.M), ['robot_udp', 'robot_tcp'])
        with open(os.path.join(out, 'robot', 'robot.pb.c')) as handle:
            self.assertEqual(sorted(re.findall(r'"(robot\.\w+)", +robot_check_\w+ \}', handle.read())),
                             ['robot.Move', 'robot.Stop'])
        shutil.rmtree(os.path.join(self.tmp, 'packets'), ignore_errors=True)
        _, manifest = self.gen_packets(root, '--mode', 'protocol')
        self.assertTrue(all(e['any_wrapped'] for e in manifest['packets']))
        self.check_with_protocol_filter(root, manifest)

    def test_packets_for_one_protocol_when_another_is_broken(self):
        """packets --unit good works when another protocol of the protos directory does not
        compile (a missing import): that one is left out of the dissector schema and named."""

        root = os.path.join(self.tmp, 'onebroken')
        for unit, text in (('good', 'syntax = "proto3";\npackage good;\nimport "validate.proto";\n'
                                    'message Move { uint32 speed = 1 [(validate.rules).uint32.lte = 9]; }\n'),
                           ('bad', 'syntax = "proto3";\npackage bad;\nimport "somewhere/missing.proto";\n'
                                   'message X { uint32 a = 1; }\n')):
            os.makedirs(os.path.join(root, unit))
            with open(os.path.join(root, unit, unit + '.proto'), 'w') as handle:
                handle.write(text)
        result, manifest = self.gen_packets(root, '--unit', 'good')
        self.assertEqual(set(e['unit'] for e in manifest['packets']), {'good'})
        self.assertEqual([s['protocol'] for s in result['skipped_protocols']], ['bad'])
        self.assertIn('missing.proto', result['skipped_protocols'][0]['error'])
        self.assertIn('Left out of the dissector', result['summary'])
        # The protocol asked for must still compile: its own errors stop the run.
        out = os.path.join(self.tmp, 'packets_bad')
        status, _, err = run_backend('gen-packets', '--protos-root', root, '--out', out, '--unit', 'bad',
                                     '--plugins-dir', os.path.join(self.tmp, 'plugins'))
        self.assertNotEqual(status, 0)

    def test_vendored_any_is_not_defined_twice(self):
        """A protocol with its own copy of any.proto under another path (vendor/google/protobuf/
        any.proto) uses that copy: google/protobuf/any.proto is not compiled as well (protoc:
        "google.protobuf.Any" is already defined), and its Any gets the exact sizes."""

        root = os.path.join(self.tmp, 'vendored')
        vendor = os.path.join(root, 'robot', 'vendor', 'google', 'protobuf')
        os.makedirs(vendor)
        shutil.copyfile(os.path.join(PKG_DIR, 'validate_proto', 'google', 'protobuf', 'any.proto'),
                        os.path.join(vendor, 'any.proto'))
        with open(os.path.join(root, 'robot', 'robot.proto'), 'w') as handle:
            handle.write('syntax = "proto3";\npackage robot;\nimport "validate.proto";\n'
                         'import "vendor/google/protobuf/any.proto";\n'
                         'message Move { uint32 speed = 1 [(validate.rules).uint32.lte = 9]; }\n'
                         'message Stop { uint32 code = 1 [(validate.rules).uint32.lte = 3]; }\n'
                         'message Box { google.protobuf.Any item = 1; }\n')
        out = os.path.join(self.tmp, 'vendored_gen')
        status, result, err = run_backend('gen-c', '--protos-root', root, '--out', out, '--with-runtime')
        self.assertEqual(status, 0, err or result)
        unit = result['units'][0]
        self.assertEqual(unit['protocol_filter'], 'robot_udp')
        self.assertEqual(unit['prefixed_imports'], {'vendor/google/protobuf/any.proto': 'robot_google_protobuf'})
        with open(os.path.join(out, 'robot', 'robot.pb.h')) as handle:
            header = handle.read()
        self.assertRegex(header, r'char type_url\[\d+\];')            # static, sized
        shutil.rmtree(os.path.join(self.tmp, 'packets'), ignore_errors=True)
        _, manifest = self.gen_packets(root, '--mode', 'protocol')
        self.check_with_protocol_filter(root, manifest)

    def check_with_protocol_filter(self, root, manifest):
        by_unit = {}
        for entry in manifest['packets']:
            by_unit.setdefault(entry['unit'], []).append(entry)
        self.assertTrue(by_unit)
        for unit, entries in by_unit.items():
            out = os.path.join(self.tmp, 'cp_' + unit)
            status, result, err = run_backend('gen-c', '--protos-root', root, '--unit', unit, '--out', out,
                                              '--with-runtime')
            self.assertEqual(status, 0, err)
            if not result['units'][0]['protocol_filter']:
                # The C protocol filter needs the unit to use google.protobuf.Any.
                self.assertIn('google.protobuf.Any', result['units'][0]['protocol_filter_error'])
                continue
            self.assertEqual(result['units'][0]['protocol_filter'], unit + '_udp')
            unit_dir = os.path.join(out, unit)
            lines = ['#include <stdio.h>', '#include "%s.pb.h"' % unit]
            checks = []
            for path in sorted(set(entry['files'][0] for entry in entries)):
                lines.append('#include "%s"' % path.replace('\\', '/'))
            for entry in entries:
                ident = 'packet_%03d_%s_%s' % (entry['frame'], entry['message'].replace('.', '_'), entry['expect'])
                checks.append('    printf("%%d %%d\\n", %d, %s_udp(NULL, %s, sizeof(%s)));'
                              % (entry['frame'], unit, ident, ident))
            lines += ['int main(void) {'] + checks + ['    return 0;', '}', '']
            main = os.path.join(unit_dir, 'main_protocol.c')
            with open(main, 'w') as handle:
                handle.write('\n'.join(lines))
            exe = os.path.join(unit_dir, 'protocol.exe')
            sources = [os.path.join(unit_dir, f) for f in os.listdir(unit_dir) if f.endswith('.c')]
            build = subprocess.run(find_cc() + ['-std=c99', '-I', unit_dir, '-o', exe] + sources,
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
            self.assertEqual(build.returncode, 0, build.stdout[-3000:])
            run = subprocess.run([exe], stdout=subprocess.PIPE, universal_newlines=True)
            verdicts = dict((int(a), b == '0') for a, b in (line.split() for line in run.stdout.splitlines()))
            for entry in entries:
                self.assertEqual('passed' if verdicts[entry['frame']] else 'dropped', entry['expect'],
                                 '%s frame %d %s %s' % (unit, entry['frame'], entry['message'], entry['violate']))

    def test_gen_c_exports_packet_filters(self):
        status, result, err = run_backend('gen-c', '--protos-root', FIXTURES, '--out', self.tmp)
        self.assertEqual(status, 0, err)
        units = dict((u['unit'], u) for u in result['units'])
        # No port map: the roots no other message of the unit refers to.
        # envelope uses Any: only its protocol filter. telemetry does not: its root message gets one.
        self.assertEqual(units['envelope']['filters'], [])
        self.assertEqual(units['envelope']['protocol_filter'], 'envelope_udp')
        self.assertNotIn('filter_entrypoints', units['envelope'])
        self.assertEqual(units['telemetry']['filters'], ['telemetry_udp'])
        self.assertIn('int envelope_tcp(void *ctx, const uint8_t *packet, '
                      'size_t packet_size, bool is_to_server);', self.read('envelope', 'envelope.pb.h'))
        self.assertNotIn('demo_envelope_Envelope_filter_', self.read('envelope', 'envelope.pb.c'))

    def test_gen_c_filters_from_port_map(self):
        status, result, err = run_backend('gen-c', '--protos-root', STRESS_PROTOS, '--unit', 'fleet',
                                          '--out', self.tmp, '--port-map', STRESS_PORTS)
        self.assertEqual(status, 0, err)
        unit = result['units'][0]
        # fleet uses Any: one protocol filter, whatever the port map says (the port map is for Wireshark).
        self.assertEqual(unit['filters'], [])
        self.assertEqual(unit['protocol_filter'], 'fleet_udp')
        self.assertNotIn('filter_errors', unit)
        # A path is a field name plus an array index ("readings[65535]").
        self.assertEqual(unit['recommended_defines'], {'PB_VALIDATE_MAX_PATH_DEPTH': 2,
                                                       'PB_VALIDATE_MAX_PATH_LENGTH': 19})
        self.assertIn('-DPB_VALIDATE_MAX_PATH_DEPTH=2 -DPB_VALIDATE_MAX_PATH_LENGTH=19', result['summary'])
        self.assertIn('fleet.pb.h, fleet.pb.c, fleet_validate.h, fleet_validate.c', result['summary'])

    def test_gen_c_no_filter(self):
        status, result, err = run_backend('gen-c', '--protos-root', FIXTURES, '--unit', 'envelope',
                                          '--out', self.tmp, '--no-filter')
        self.assertEqual(status, 0, err)
        self.assertEqual(result['units'][0]['filters'], [])

    @unittest.skipIf(find_cc() is None, 'no C compiler (gcc/clang/cc, CC, or pip install ziglang)')
    def test_gen_c_output_builds_and_filters(self):
        status, result, err = run_backend('gen-c', '--protos-root', FIXTURES, '--unit', 'telemetry',
                                          '--out', self.tmp, '--with-runtime')
        self.assertEqual(status, 0, err)
        unit_dir = os.path.join(self.tmp, 'telemetry')
        # device_name has min_len 1: without it the packet is rejected.
        good = f_bytes(1, f_varint(1, 7)) + f_bytes(2, 'dev-1')
        bad = f_bytes(1, f_varint(1, 7)) + f_varint(7, 1)
        main = os.path.join(unit_dir, 'main_check.c')
        with open(main, 'w') as handle:
            handle.write('\n'.join([
                '#include <stdio.h>',
                '#include "telemetry.pb.h"',
                'static const uint8_t good[] = {%s};' % ', '.join(str(b) for b in good),
                'static const uint8_t bad[] = {%s};' % ', '.join(str(b) for b in bad),
                'int main(void) {',
                '    printf("%d %d\\n", telemetry_udp(NULL, good, sizeof(good)),',
                '           telemetry_udp(NULL, bad, sizeof(bad)));',
                '    return 0;',
                '}', '']))
        exe = os.path.join(unit_dir, 'check.exe')
        sources = [os.path.join(unit_dir, f) for f in os.listdir(unit_dir) if f.endswith('.c')]
        build = subprocess.run(find_cc() + ['-std=c99', '-Wall', '-Werror', '-I', unit_dir, '-o', exe] + sources,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
        self.assertEqual(build.returncode, 0, build.stdout)
        run = subprocess.run([exe], stdout=subprocess.PIPE, universal_newlines=True)
        self.assertEqual(run.stdout.split(), ['0', '-1'])

    def test_gen_c_with_runtime_copies_it_as_separate_files(self):
        status, result, err = run_backend('gen-c', '--protos-root', FIXTURES, '--unit', 'telemetry',
                                          '--out', self.tmp, '--with-runtime')
        self.assertEqual(status, 0, err)
        files = set(os.listdir(os.path.join(self.tmp, 'telemetry')))
        self.assertEqual(files, {'telemetry.pb.c', 'telemetry.pb.h', 'telemetry_validate.c', 'telemetry_validate.h',
                                 'pb.h', 'pb_common.h', 'pb_common.c',
                                 'pb_encode.h', 'pb_encode.c', 'pb_decode.h', 'pb_decode.c',
                                 'pb_validate.h', 'pb_validate.c', 'pb_filter_macros.h'})

    def test_gen_c_writes_only_generated_files_by_default(self):
        status, result, err = run_backend('gen-c', '--protos-root', FIXTURES, '--unit', 'telemetry',
                                          '--out', self.tmp)
        self.assertEqual(status, 0, err)
        self.assertEqual(set(os.listdir(os.path.join(self.tmp, 'telemetry'))),
                         {'telemetry.pb.c', 'telemetry.pb.h', 'telemetry_validate.c', 'telemetry_validate.h'})

    def test_units_names_only(self):
        status, result, err = run_backend('units', '--protos-root', FIXTURES, '--names-only')
        self.assertEqual(status, 0, err)
        self.assertEqual(result['units'], ['envelope', 'telemetry'])
        self.assertEqual(result['merged_into'], {})

    def test_units_imported_by_another_unit(self):
        status, result, err = run_backend('units', '--protos-root', STRESS_PROTOS, '--names-only')
        self.assertEqual(status, 0, err)
        # fleet imports "shared/units.proto": fleet.c already contains shared's code.
        self.assertEqual(result['merged_into'], {'shared': ['fleet']})

    def test_gen_c_predicts_filter_modes(self):
        from gen import predicted_mode
        from protos import Unit, setup_nanopb
        from backend import DEFAULT_NANOPB_ROOT
        setup_nanopb(DEFAULT_NANOPB_ROOT)
        unit = Unit(STRESS_PROTOS, 'fleet', [])
        self.assertEqual(predicted_mode(unit, 'fleet.envelope.Envelope'), 'single')  # Any + oneof
        self.assertEqual(predicted_mode(unit, 'fleet.telemetry.Frame'), 'single')    # two Any
        self.assertEqual(predicted_mode(unit, 'fleet.status.Status'), 'auto')

    def test_gen_c_with_runtime_and_without_validation(self):
        status, result, err = run_backend('gen-c', '--protos-root', FIXTURES, '--unit', 'telemetry',
                                          '--out', self.tmp, '--with-runtime', '--no-validate')
        self.assertEqual(status, 0, err)
        files = set(os.listdir(os.path.join(self.tmp, 'telemetry')))
        self.assertTrue({'pb.h', 'pb_encode.c', 'pb_decode.c', 'pb_common.c'} <= files)
        self.assertNotIn('pb_validate.c', files)
        self.assertNotIn('telemetry_validate.c', files)
        with open(os.path.join(self.tmp, 'telemetry', 'telemetry.pb.h')) as handle:
            self.assertNotIn('pb_validate', handle.read())

    def test_gen_data_formats_round_trip(self):
        status, result, err = run_backend('gen-data', '--protos-root', FIXTURES, '--unit', 'envelope',
                                          '--out', self.tmp, '--seed', '5', '--messages', 'Envelope')
        self.assertEqual(status, 0, err)
        data_dir = os.path.join(self.tmp, 'envelope', 'data')
        base = os.path.join(data_dir, 'demo_envelope_Envelope')
        with open(base + '.bin', 'rb') as handle:
            data = handle.read()
        with open(base + '.hex') as handle:
            self.assertEqual(handle.read().strip(), data.hex())
        with open(base + '.h') as handle:
            c_array = handle.read()
        self.assertIn('#define DEMO_ENVELOPE_ENVELOPE_DATA_SIZE %du' % len(data), c_array)
        self.assertIn('static const uint8_t demo_envelope_Envelope_data[%d]' % len(data), c_array)
        self.assertEqual(len(re.findall(r'0x[0-9a-f]{2}', c_array)), len(data))

        from datagen import DataGenerator
        gen = DataGenerator(os.path.join(FIXTURES, 'envelope', 'envelope.proto'),
                            [FIXTURES, WIRESHARK_INCLUDE])
        msg = gen.registry.get_message_class('demo.envelope.Envelope')()
        msg.ParseFromString(data)
        self.assertIn(msg.body.type_url, ('type.googleapis.com/demo.payloads.Ping',
                                          'type.googleapis.com/demo.payloads.Command'))

    def test_gen_data_count_and_invalid(self):
        status, result, err = run_backend('gen-data', '--protos-root', FIXTURES, '--unit', 'telemetry',
                                          '--out', self.tmp, '--seed', '1', '--count', '2',
                                          '--messages', 'Telemetry', '--invalid', '--formats', 'hex')
        self.assertEqual(status, 0, err)
        names = sorted(os.listdir(os.path.join(self.tmp, 'telemetry', 'data')))
        self.assertEqual(names, ['demo_telemetry_Telemetry_0_invalid.hex', 'demo_telemetry_Telemetry_0_invalid.txt',
                                 'demo_telemetry_Telemetry_1_invalid.hex', 'demo_telemetry_Telemetry_1_invalid.txt'])

    def test_schema_contents(self):
        path = os.path.join(self.tmp, 'schema.luadata')
        status, result, err = run_backend('schema', '--protos-root', FIXTURES, '--out', path)
        self.assertEqual(status, 0, err)
        self.assertIn('google.protobuf.Any', result['messages'])
        self.assertIn('demo.payloads.Command', result['messages'])
        with open(path) as handle:
            text = handle.read()
        self.assertIn('["demo.common.Unit"] = { [0] = "UNIT_UNKNOWN", [1] = "UNIT_CELSIUS", [2] = "UNIT_VOLT" }',
                      text)
        self.assertNotIn('validate.', text)

    def test_install_dissector_and_port_map(self):
        status, result, err = run_backend('install-dissector', '--protos-root', FIXTURES,
                                          '--plugins-dir', self.tmp,
                                          '--port-map', 'udp:5000=demo.envelope.Envelope,tcp:7000=demo.payloads.Ping')
        self.assertEqual(status, 0, err)
        self.assertTrue(os.path.isfile(os.path.join(self.tmp, 'nanopb_any_dissector.lua')))
        with open(os.path.join(self.tmp, 'nanopb', 'ports.luadata')) as handle:
            ports = handle.read()
        self.assertIn('port = 5000, message = "demo.envelope.Envelope"', ports)
        self.assertEqual(result['ports'], ['udp:5000=demo.envelope.Envelope', 'tcp:7000=demo.payloads.Ping'])

    def vendored_layout(self):
        """protocol1/protocolvalid/ron.proto with its imports vendored in subfolders."""

        unit = os.path.join(self.tmp, 'protocol1', 'protocolvalid')
        for name in ('validate', 'nanopb'):
            os.makedirs(os.path.join(unit, name))
            shutil.copy(option_proto(name), os.path.join(unit, name))
        # A flat copy of the google protos: not importable, and not a unit either.
        os.makedirs(os.path.join(unit, 'google'))
        with open(os.path.join(unit, 'google', 'timestamp.proto'), 'w') as handle:
            handle.write('syntax = "proto3";\npackage flat;\nmessage Timestamp { int64 seconds = 1; }\n')
        with open(os.path.join(unit, 'ron.proto'), 'w') as handle:
            handle.write('syntax = "proto3";\npackage ron;\n'
                         'import "google/protobuf/timestamp.proto";\n'
                         'import "validate/validate.proto";\n'
                         'import "nanopb/nanopb.proto";\n'
                         'message Ron {\n'
                         '  google.protobuf.Timestamp ts = 1;\n'
                         '  uint32 a = 2 [(validate.rules).uint32.lte = 9];\n'
                         '  string name = 3 [(nanopb).max_size = 8];\n'
                         '}\n')
        return unit

    def assert_only_ron_generated(self, status, result, err):
        self.assertEqual(status, 0, err)
        self.assertEqual([r['unit'] for r in result['units']], ['protocolvalid'])
        self.assertEqual(result['units'][0]['filters'], ['protocolvalid_udp'])
        out = os.path.join(self.tmp, 'out', 'protocolvalid')
        with open(os.path.join(out, 'protocolvalid.pb.h')) as handle:
            header = handle.read()
        self.assertIn('} ron_Ron;', header)
        self.assertNotIn('validate/validate.pb.h', header)
        self.assertNotIn('nanopb/nanopb.pb.h', header)
        self.assertNotIn('validate_RepeatedRules', header)

    def test_gen_c_folder_of_units_with_vendored_imports(self):
        unit = self.vendored_layout()
        self.assert_only_ron_generated(*run_backend('gen-c', '--protos-root', os.path.dirname(unit),
                                                    '--out', os.path.join(self.tmp, 'out')))

    def test_gen_c_from_the_unit_folder_itself(self):
        unit = self.vendored_layout()
        self.assert_only_ron_generated(*run_backend('gen-c', '--protos-root', unit,
                                                    '--out', os.path.join(self.tmp, 'out')))
        status, result, err = run_backend('units', '--protos-root', unit, '--names-only')
        self.assertEqual(status, 0, err)
        self.assertEqual(result['units'], ['protocolvalid'])

    def test_loose_shared_proto_does_not_hide_unit_folders(self):
        with open(os.path.join(self.tmp, 'common.proto'), 'w') as handle:
            handle.write('syntax = "proto3";\npackage common;\nmessage C { uint32 a = 1; }\n')
        os.makedirs(os.path.join(self.tmp, 'app'))
        with open(os.path.join(self.tmp, 'app', 'app.proto'), 'w') as handle:
            handle.write('syntax = "proto3";\npackage app;\nimport "common.proto";\nmessage A { common.C c = 1; }\n')
        status, result, err = run_backend('units', '--protos-root', self.tmp, '--names-only')
        self.assertEqual(status, 0, err)
        self.assertEqual(result['units'], ['app'])

    def compile_each(self, cc, flags, sources):
        """Compile every source on its own: some compilers (zig cc) refuse -c with several files."""

        for source in sources:
            obj = os.path.join(self.tmp, os.path.basename(source) + '.o')
            build = subprocess.run(cc + flags + ['-c', source, '-o', obj], cwd=self.tmp,
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
            self.assertEqual(build.returncode, 0, source + ': ' + build.stdout[-3000:])

    def write_tree(self, root, files):
        for path, text in files.items():
            full = os.path.join(root, *path.split('/'))
            os.makedirs(os.path.dirname(full), exist_ok=True)
            with open(full, 'w') as handle:
                handle.write(text)

    def nested_layout(self):
        """protos/protocol_A with protocol_a/ and infrastructure/{enums,messages,validate}/,
        imported three ways: same folder, unit folder, protos root."""

        root = os.path.join(self.tmp, 'protos')
        with open(option_proto('validate')) as handle:
            validate = handle.read()
        self.write_tree(root, {
            'protocol_A/infrastructure/validate/validate.proto': validate,
            'protocol_A/infrastructure/enums/enums.proto':
                'syntax = "proto3";\npackage infra;\nenum Status { OK = 0; BAD = 1; }\n',
            'protocol_A/infrastructure/messages/header.proto':
                'syntax = "proto3";\npackage infra;\nimport "enums/enums.proto";\n'
                'message Header { Status status = 1; uint32 seq = 2; }\n',
            'protocol_A/protocol_a/enums.proto':
                'syntax = "proto3";\npackage pa;\nenum Mode { IDLE = 0; RUN = 1; }\n',
            'protocol_A/protocol_a/structure.proto':
                'syntax = "proto3";\npackage pa;\nimport "enums.proto";\n'
                'import "infrastructure/messages/header.proto";\n'
                'message Structure { Mode mode = 1; infra.Header header = 2; }\n',
            'protocol_A/protocol_a/messages.proto':
                'syntax = "proto3";\npackage pa;\nimport "protocol_A/protocol_a/structure.proto";\n'
                'import "validate/validate.proto";\n'
                'message Msg { Structure s = 1; uint32 level = 2 [(validate.rules).uint32.lte = 5]; }\n',
        })
        return root

    def test_units_in_nested_folders(self):
        root = self.nested_layout()
        status, result, err = run_backend('units', '--protos-root', root, '--names-only')
        self.assertEqual(status, 0, err)
        self.assertEqual(result['units'], ['protocol_A'])
        status, result, err = run_backend('units', '--protos-root', root)
        self.assertEqual(status, 0, err)
        unit = result['units'][0]
        self.assertEqual(unit['protos'], ['infrastructure/enums/enums.proto', 'infrastructure/messages/header.proto',
                                          'protocol_a/enums.proto', 'protocol_a/messages.proto',
                                          'protocol_a/structure.proto'])
        self.assertEqual(sorted(unit['messages']), ['infra.Header', 'pa.Msg', 'pa.Structure'])

    def test_gen_c_nested_folders(self):
        root = self.nested_layout()
        out = os.path.join(self.tmp, 'out')
        status, result, err = run_backend('gen-c', '--protos-root', root, '--out', out, '--with-runtime')
        self.assertEqual(status, 0, err)
        self.assertEqual(result['units'][0]['filters'], ['protocol_A_udp'])
        self.assertNotIn('needs_field_32bit', result['units'][0])
        unit_dir = os.path.join(out, 'protocol_A')
        with open(os.path.join(unit_dir, 'protocol_A.pb.h')) as handle:
            header = handle.read()
        for ctype in ('} infra_Header;', '} pa_Structure;', '} pa_Msg;'):
            self.assertIn(ctype, header)
        self.assertNotIn('validate_RepeatedRules', header)
        cc = find_cc()
        if cc:
            sources = [os.path.join(unit_dir, f) for f in os.listdir(unit_dir) if f.endswith('.c')]
            self.compile_each(cc, ['-std=c99', '-I', unit_dir], sources)

    def test_nested_folders_same_file_two_import_names(self):
        root = os.path.join(self.tmp, 'protos')
        self.write_tree(root, {
            'p/common/c.proto': 'syntax = "proto3";\npackage c;\nmessage C { uint32 a = 1; }\n',
            'p/x/x.proto': 'syntax = "proto3";\npackage x;\nimport "common/c.proto";\nmessage X { c.C c = 1; }\n',
            'p/y/y.proto': 'syntax = "proto3";\npackage y;\nimport "p/common/c.proto";\nmessage Y { c.C c = 1; }\n',
        })
        status, _, err = run_backend('units', '--protos-root', root)
        self.assertEqual(status, 1)
        self.assertIn('imported both as', err)

    def test_nested_arrays_have_no_empty_macro_arguments(self):
        root = os.path.join(self.tmp, 'protos')
        self.write_tree(root, {'arr/arr.proto':
                               'syntax = "proto3";\npackage arr;\nimport "nanopb.proto";\nimport "validate.proto";\n'
                               'message Item { uint32 v = 1 [(validate.rules).uint32.lte = 9]; }\n'
                               'message Box {\n'
                               '  repeated Item items = 1 [(nanopb).max_count = 4];\n'
                               '  repeated Item fixed = 2 [(nanopb).max_count = 2, (nanopb).fixed_count = true];\n'
                               '  map<uint32, Item> by_id = 3 [(nanopb).max_count = 3];\n'
                               '  uint32 plain = 4;\n'
                               '}\n'})
        out = os.path.join(self.tmp, 'out')
        status, result, err = run_backend('gen-c', '--protos-root', root, '--out', out, '--with-runtime')
        self.assertEqual(status, 0, err)
        unit_dir = os.path.join(out, 'arr')
        with open(os.path.join(unit_dir, 'arr_validate.c')) as handle:
            source = handle.read()
        self.assertIsNone(re.search(r',\s*,', source), source)
        self.assertIn('PB_VALIDATE_NESTED_MSG_REPEATED(ctx, arr_validate_Item, msg, items, violations);', source)
        self.assertIn('PB_VALIDATE_NESTED_MSG_FIXARRAY(ctx, arr_validate_Item, msg, fixed, violations);', source)
        self.assertIn('PB_VALIDATE_NESTED_MAP_VALUES(ctx, arr_validate_Item, msg, by_id, violations);', source)
        for chatter in ('/* Validate field:', 'Fields without constraints', '/* Validate oneof', '/* Message rule:'):
            self.assertNotIn(chatter, source)
        cc = find_cc()
        if cc:
            sources = [os.path.join(unit_dir, f) for f in os.listdir(unit_dir) if f.endswith('.c')]
            self.compile_each(cc, ['-std=c99', '-Wall', '-Werror', '-I', unit_dir], sources)

    def test_generated_c_layout_and_declarations(self):
        """Declarations open their block (C89 style), preprocessor lines start in
        column 0, no reserved __ names, no trailing spaces or blank-line runs."""

        cc = find_cc()
        unit_dirs = []
        for index, root in enumerate((RULES_PROTOS, STRESS_PROTOS)):
            out = os.path.join(self.tmp, 'out%d' % index)
            status, result, err = run_backend('gen-c', '--protos-root', root, '--out', out, '--with-runtime')
            self.assertEqual(status, 0, err)
            unit_dirs += [os.path.join(out, unit) for unit in sorted(os.listdir(out))]
        for unit_dir in unit_dirs:
            generated = [f for f in os.listdir(unit_dir) if not f.startswith('pb')]
            for name in generated:
                with open(os.path.join(unit_dir, name)) as handle:
                    text = handle.read()
                self.assertIsNone(re.search(r'^[ \t]+#', text, re.M), '%s: indented preprocessor line' % name)
                self.assertIsNone(re.search(r'[ \t]+$', text, re.M), '%s: trailing whitespace' % name)
                self.assertNotIn('\n\n\n', text, '%s: more than one blank line' % name)
                self.assertIsNone(re.search(r'\b__pb_', text), '%s: reserved identifier' % name)
                self.assertIsNone(re.search(r'\bfor \((?:pb_size_t|size_t|int) \w+ =', text),
                                  '%s: declaration in a for header' % name)
            if cc:
                sources = [os.path.join(unit_dir, f) for f in os.listdir(unit_dir) if f.endswith('.c')]
                include, _ = unit_build(unit_dir)
                self.compile_each(cc, ['-std=c99', '-Wall', '-Wextra', '-Wdeclaration-after-statement',
                                       '-Werror'] + include, sources)

    def test_protocols_sharing_imports_link_into_one_program(self):
        """Two protocols importing google/protobuf/timestamp.proto and the same local
        .proto, generated in SEPARATE runs and with different .options for the shared
        file: each carries the imports under its own prefix (alpha_shared_Point,
        beta_shared_Point), the filters are <folder>_udp, and both link into one program."""

        root = os.path.join(self.tmp, 'protos')
        unit = ('syntax = "proto3";\npackage %(p)s;\nimport "google/protobuf/timestamp.proto";\n'
                'import "shared.proto";\nmessage %(m)s { google.protobuf.Timestamp at = 1; '
                'shared.Point where = 2; uint32 id = 3; }\n')
        self.write_tree(root, {
            'shared.proto': 'syntax = "proto3";\npackage shared;\nmessage Point { int32 x = 1; string tag = 2; }\n',
            'shared.options': 'shared.Point.tag max_size:8\n',
            'alpha/alpha.proto': unit % {'p': 'alpha', 'm': 'A'},
            'beta/beta.proto': unit % {'p': 'beta', 'm': 'B'},
        })
        outs = {}
        for name in ('alpha', 'beta'):
            if name == 'beta':  # beta sees the shared file with another size
                with open(os.path.join(root, 'shared.options'), 'w') as handle:
                    handle.write('shared.Point.tag max_size:16\n')
            outs[name] = os.path.join(self.tmp, 'out_' + name)
            status, result, err = run_backend('gen-c', '--protos-root', root, '--out', outs[name],
                                              '--with-runtime', '--unit', name)
            self.assertEqual(status, 0, err)
            self.assertEqual(sorted(result['units'][0]['prefixed_imports']),
                             ['google/protobuf/timestamp.proto', 'shared.proto'])
            self.assertNotIn('common', result)
            with open(os.path.join(outs[name], name, name + '.pb.h')) as handle:
                text = handle.read()
            self.assertIn('%s_google_protobuf_Timestamp_msg' % name, text)
            self.assertIn('%s_shared_Point where;' % name, text)
            self.assertNotIn(' google_protobuf_Timestamp_msg', text)
        with open(os.path.join(outs['alpha'], 'alpha', 'alpha.pb.h')) as handle:
            self.assertIn('char tag[8];', handle.read())
        with open(os.path.join(outs['beta'], 'beta', 'beta.pb.h')) as handle:
            self.assertIn('char tag[16];', handle.read())

        cc = find_cc()
        if not cc:
            return
        main = os.path.join(self.tmp, 'main.c')
        with open(main, 'w') as handle:
            handle.write('#include "alpha_validate.h"\n#include "beta_validate.h"\n#include <stdio.h>\n'
                         'int main(void) {\n    alpha_A a = alpha_A_init_zero;\n    beta_B b = beta_B_init_zero;\n'
                         '    printf("%d %d\\n", (int)(alpha_A_msg.field_count + beta_B_msg.field_count),'
                         ' (int)(alpha_google_protobuf_Timestamp_msg.field_count +'
                         ' beta_google_protobuf_Timestamp_msg.field_count + a.id + b.id));\n'
                         '    return 0;\n}\n')
        alpha_dir, beta_dir = os.path.join(outs['alpha'], 'alpha'), os.path.join(outs['beta'], 'beta')
        # The runtime once (alpha's copy); beta contributes only its own files.
        sources = [main] + [os.path.join(alpha_dir, f) for f in os.listdir(alpha_dir) if f.endswith('.c')]
        sources += [os.path.join(beta_dir, f) for f in os.listdir(beta_dir)
                    if f.endswith('.c') and f.startswith('beta')]
        include = ['-I', alpha_dir, '-I', beta_dir]
        objects = []
        for index, source in enumerate(sources):
            obj = os.path.join(self.tmp, 'o%d.o' % index)
            build = subprocess.run(cc + ['-std=c99', '-Wall', '-Werror'] + include + ['-c', source, '-o', obj],
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
            self.assertEqual(build.returncode, 0, source + ': ' + build.stdout[-3000:])
            objects.append(obj)
        exe = os.path.join(self.tmp, 'all.exe')
        link = subprocess.run(cc + objects + ['-o', exe], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              universal_newlines=True)
        self.assertEqual(link.returncode, 0, link.stdout[-3000:])
        run = subprocess.run([exe], stdout=subprocess.PIPE, universal_newlines=True)
        self.assertEqual(run.returncode, 0)
        self.assertEqual(run.stdout.split(), ['6', '4'])

    def test_one_run_puts_the_runtime_once_in_common(self):
        out = os.path.join(self.tmp, 'out')
        status, result, err = run_backend('gen-c', '--protos-root', FIXTURES, '--out', out, '--with-runtime')
        self.assertEqual(status, 0, err)
        self.assertIn('pb_decode.c', result['common']['files'])
        for unit in result['units']:
            self.assertFalse(any(f.startswith('pb_') or f == 'pb.h' for f in os.listdir(unit['dir'])), unit['dir'])
        envelope = next(u for u in result['units'] if u['unit'] == 'envelope')
        self.assertEqual(envelope['protocol_filter'], 'envelope_udp')

    def test_compile_if_and_header_dir(self):
        """--compile-if puts every generated .c (never a .h) inside '#ifdef NAME ... #endif /* NAME */'
        (the name is never unit-prefixed); --c-include / --h-include put a different first
        #include in the .c and the .h files; --header-dir filter/{unit} makes the generated files
        include each other as "filter/<unit>/..."; the files then compile from a src/filter/<unit>/
        tree with -DNAME, and the .c files to nothing without it."""

        out = os.path.join(self.tmp, 'out')
        status, result, err = run_backend('gen-c', '--protos-root', FIXTURES, '--out', out, '--with-runtime',
                                          '--unit', 'envelope', '--header-dir', 'filter/{unit}',
                                          '--compile-if', 'CONFIG_COMPILE_FILTER',
                                          '--c-include', 'filter_source_include.h',
                                          '--h-include', 'filter_types_include.h')
        self.assertEqual(status, 0, err)
        unit_dir = os.path.join(out, 'envelope')
        for name in ('envelope.pb.c', 'envelope_validate.c'):
            with open(os.path.join(unit_dir, name)) as handle:
                text = handle.read()
            # The project header comes first, then the gate, then everything else.
            self.assertIn(' */\n#include "filter_source_include.h"\n#ifdef CONFIG_COMPILE_FILTER\n', text, name)
            self.assertLess(text.index('filter_source_include.h'), text.index('#ifdef CONFIG_COMPILE_FILTER'), name)
            self.assertTrue(text.endswith('#endif /* CONFIG_COMPILE_FILTER */\n'), name)
            self.assertNotIn('#define CONFIG_COMPILE_FILTER', text, name)
            self.assertNotIn('filter_types_include.h', text, name)
        for name in ('envelope.pb.h', 'envelope_validate.h'):
            with open(os.path.join(unit_dir, name)) as handle:
                text = handle.read()
            # Headers: their own first include, then the include guard; no gate.
            self.assertIn(' */\n#include "filter_types_include.h"\n#ifndef NANOPB_UNIT_ENVELOPE_', text, name)
            self.assertNotIn('CONFIG_COMPILE_FILTER', text, name)
            self.assertNotIn('filter_source_include.h', text, name)
        # --first-include is the older name of --c-include: the .c files only.
        old_out = os.path.join(self.tmp, 'old')
        status, _, err = run_backend('gen-c', '--protos-root', FIXTURES, '--out', old_out, '--unit', 'envelope',
                                     '--first-include', 'filter_source_include.h')
        self.assertEqual(status, 0, err)
        for name, expected in (('envelope.pb.c', True), ('envelope.pb.h', False)):
            with open(os.path.join(old_out, 'envelope', name)) as handle:
                self.assertEqual('#include "filter_source_include.h"' in handle.read(), expected, name)
        with open(os.path.join(unit_dir, 'envelope.pb.c')) as handle:
            text = handle.read()
        self.assertIn('#include "filter/envelope/envelope_validate.h"', text)
        self.assertIn('static const pb_filter_route_t envelope_routes[] = {', text)
        self.assertNotIn('#define', text.split('PB_BIND(')[-1])   # the filter defines no macros
        with open(os.path.join(unit_dir, 'envelope_validate.h')) as handle:
            self.assertIn('#include "filter/envelope/envelope.pb.h"', handle.read())
        status, _, err = run_backend('gen-c', '--protos-root', FIXTURES, '--out', out, '--unit', 'envelope',
                                     '--compile-if', '9X')
        self.assertEqual(status, 1)
        self.assertIn('not a C identifier', err)

        cc = find_cc()
        if not cc:
            return
        src = os.path.join(self.tmp, 'src')
        shutil.copytree(unit_dir, os.path.join(src, 'filter', 'envelope'))
        with open(os.path.join(src, 'filter_source_include.h'), 'w') as handle:
            handle.write('/* the project defines CONFIG_COMPILE_FILTER here */\n')
        with open(os.path.join(src, 'filter_types_include.h'), 'w') as handle:
            handle.write('/* the project\'s types for the headers */\n')
        sources = [os.path.join(src, 'filter', 'envelope', f)
                   for f in os.listdir(os.path.join(src, 'filter', 'envelope')) if f.endswith('.c')]
        flags = ['-std=c99', '-Wall', '-Wextra', '-Werror', '-I', src,
                 '-I', os.path.join(src, 'filter', 'envelope')]
        self.compile_each(cc, flags + ['-DCONFIG_COMPILE_FILTER'], sources)
        # Compiled out: the files compile to nothing.
        self.compile_each(cc, flags, [s for s in sources if 'envelope' in os.path.basename(s)])

    def test_rule_on_callback_field_is_an_error(self):
        """A rule on a field without max_size (a pb_callback_t) fails generation with a
        message naming the field, instead of writing C that does not compile."""

        root = os.path.join(self.tmp, 'protos')
        self.write_tree(root, {'cb/cb.proto': 'syntax = "proto3";\npackage cb;\nimport "validate.proto";\n'
                               'message M { string name = 1 [(validate.rules).string = {min_len: 1}]; }\n'})
        status, result, err = run_backend('gen-c', '--protos-root', root, '--out', os.path.join(self.tmp, 'out'))
        self.assertNotEqual(status, 0)
        self.assertIn('field "name" needs the field stored in the struct, but it is a callback', err)
        self.assertIn('(nanopb).max_size', err)

    def test_one_argument_drop_logger(self):
        """PB_VALIDATE_FILTER_DROP hands PB_VALIDATE_FILTER_LOG one ready-made string,
        so a logger without printf arguments compiles; an older pb_validate.h is an #error."""

        out = os.path.join(self.tmp, 'out')
        status, result, err = run_backend('gen-c', '--protos-root', FIXTURES, '--out', out, '--with-runtime',
                                          '--unit', 'envelope')
        self.assertEqual(status, 0, err)
        unit_dir = os.path.join(out, 'envelope')
        with open(os.path.join(unit_dir, 'envelope_validate.h')) as handle:
            self.assertEqual(handle.read().count('PB_VALIDATE_RUNTIME_VERSION <'), 1)
        cc = find_cc()
        if not cc:
            return
        logger = os.path.join(self.tmp, 'logger.h')
        with open(logger, 'w') as handle:
            handle.write('void my_log(const char *line);\n#define PB_VALIDATE_FILTER_LOG(line) my_log(line)\n')
        self.compile_each(cc, ['-std=c99', '-Wall', '-Werror', '-include', logger, '-I', unit_dir],
                          [os.path.join(unit_dir, 'envelope.pb.c')])
        # Debug builds also log each violated rule (root-message filters of protocols without Any).
        root = os.path.join(self.tmp, 'plain_protos')
        self.write_tree(root, {'plain/plain.proto': 'syntax = "proto3";\npackage plain;\nimport "validate.proto";\n'
                               'message Reading { uint32 level = 1 [(validate.rules).uint32 = {lte: 10}]; }\n'})
        plain_out = os.path.join(self.tmp, 'plain_out')
        status, result, err = run_backend('gen-c', '--protos-root', root, '--out', plain_out, '--with-runtime')
        self.assertEqual(status, 0, err)
        plain_dir = os.path.join(plain_out, 'plain')
        with open(os.path.join(plain_dir, 'plain.pb.c')) as handle:
            # On a drop the filter calls pb_validate_filter_report (pb_validate.h): its _CTX hook
            # calls PB_VALIDATE_FILTER_RULE below.
            self.assertIn('pb_validate_filter_report(ctx, ', handle.read())
        with open(logger, 'a') as handle:
            handle.write('#define PB_VALIDATE_FILTER_RULE(reason, path, rule, message) my_log(path)\n')
        self.compile_each(cc, ['-std=c99', '-Wall', '-Werror', '-DPB_VALIDATE_DEBUG', '-include', logger,
                               '-I', plain_dir], [os.path.join(plain_dir, 'plain.pb.c')])
        with open(os.path.join(unit_dir, 'pb_validate.h')) as handle:
            old = re.sub(r'#define PB_VALIDATE_RUNTIME_VERSION \d+', '#define PB_VALIDATE_RUNTIME_VERSION 1',
                         handle.read())
        with open(os.path.join(unit_dir, 'pb_validate.h'), 'w') as handle:
            handle.write(old)
        build = subprocess.run(cc + ['-std=c99', '-I', unit_dir, '-c', os.path.join(unit_dir, 'envelope_validate.c'),
                                     '-o', os.path.join(self.tmp, 'old.o')],
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
        self.assertNotEqual(build.returncode, 0)
        self.assertIn('pb_validate.h is older than this generated code', build.stdout)

    def test_filter_name_and_drop_logs(self):
        out = os.path.join(self.tmp, 'out')
        status, result, err = run_backend('gen-c', '--protos-root', FIXTURES, '--out', out, '--with-runtime',
                                          '--unit', 'envelope', '--filter-name', 'net_{unit}')
        self.assertEqual(status, 0, err)
        self.assertEqual(result['units'][0]['protocol_filter'], 'net_envelope_udp')
        unit_dir = os.path.join(out, 'envelope')
        header = self.read('out', 'envelope', 'envelope.pb.h')
        for decl in ('int net_envelope_udp(void *ctx, const uint8_t *packet, size_t packet_size);',
                     'int net_envelope_tcp(void *ctx, const uint8_t *packet, size_t packet_size, '
                     'bool is_to_server);'):
            self.assertIn(decl, header)
        self.assertNotIn('int envelope_udp(', header)
        self.assertNotIn('_filter_udp(', header)
        self.assertNotIn('pb_filter_t', header)
        # One filter per protocol: no per-message demo_envelope_Envelope_filter_*.
        self.assertNotIn('demo_envelope_Envelope_filter_', header)
        self.assertIn('@file envelope.pb.h', header)
        self.assertIn('@author Generated by nanopb validate', header)
        status, _, err = run_backend('gen-c', '--protos-root', FIXTURES, '--out', out, '--unit', 'envelope',
                                     '--filter-name', '9{unit}')
        self.assertEqual(status, 1)
        self.assertIn('not a C identifier', err)

        cc = find_cc()
        if not cc:
            self.skipTest('no C compiler')
        main = os.path.join(unit_dir, 'main_drop.c')
        with open(main, 'w') as handle:
            handle.write('#include <stdio.h>\n'
                         '#include "envelope.pb.h"\n'
                         'int main(void) {\n'
                         '    static const uint8_t garbage[] = { 0xff, 0xff, 0xff };\n'
                         '    printf("udp=%d tcp=%d\\n", net_envelope_udp(NULL, garbage, sizeof(garbage)),\n'
                         '           net_envelope_tcp(NULL, garbage, sizeof(garbage), true));\n'
                         '    return 0;\n'
                         '}\n')
        exe = os.path.join(unit_dir, 'drop.exe')
        sources = [os.path.join(unit_dir, f) for f in os.listdir(unit_dir) if f.endswith('.c')]
        # Release build (no PB_VALIDATE_DEBUG): drops are still logged.
        build = subprocess.run(cc + ['-std=c99', '-I', unit_dir, '-DPB_VALIDATE_FILTER_LOG(...)=printf(__VA_ARGS__)',
                                     '-include', 'stdio.h', '-o', exe] + sources,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
        self.assertEqual(build.returncode, 0, build.stdout[-3000:])
        run = subprocess.run([exe], stdout=subprocess.PIPE, universal_newlines=True)
        self.assertIn('net_envelope: drop: [decode] packet is not a google.protobuf.Any', run.stdout)
        self.assertEqual(run.stdout.count(': drop: '), 2, run.stdout)
        self.assertIn('udp=-1 tcp=-1', run.stdout)

    def test_drop_logger_with_ctx(self):
        """PB_VALIDATE_FILTER_LOG_CTX(ctx, msg) gets the ctx given to <name>_udp/_tcp, from every
        drop: the protocol filter (Any, nested checks) and a root-message filter, release and
        PB_VALIDATE_DEBUG builds, with no warning when the hooks are left empty."""

        cc = find_cc()
        if not cc:
            self.skipTest('no C compiler')
        logger = os.path.join(self.tmp, 'ctx_logger.h')
        with open(logger, 'w') as handle:
            handle.write('void filter_error(void *ctx, const char *msg);\n'
                         '#define PB_VALIDATE_FILTER_LOG_CTX(ctx, msg) filter_error((ctx), (msg))\n')
        root = os.path.join(self.tmp, 'plain_protos')
        self.write_tree(root, {'plain/plain.proto': 'syntax = "proto3";\npackage plain;\nimport "validate.proto";\n'
                               'message Reading { uint32 level = 1 [(validate.rules).uint32 = {lte: 10}]; }\n'})
        cases = [
            # (protos, unit, entry point, bad packet as C bytes, expected drop line)
            (FIXTURES, 'envelope', 'envelope', '0xff, 0xff, 0xff',
             'envelope: drop: [decode] packet is not a google.protobuf.Any'),
            (root, 'plain', 'plain', '0x08, 0x0b', 'plain: drop: [validation] '),   # level = 11 > 10
            # Any{ Envelope{ body = Any{ Envelope } } }: body.any.in allows Ping and Command only.
            (FIXTURES, 'envelope', 'envelope', BAD_BODY_PACKET,
             'envelope: drop: [validation] demo.envelope.Envelope validation failed'),
        ]
        rule_ids = {'plain': 'uint32.lte', 'envelope': 'any.in'}
        for protos, unit, entry, packet, expected in cases:
            out = os.path.join(self.tmp, 'ctx_out_' + unit)
            status, _, err = run_backend('gen-c', '--protos-root', protos, '--out', out, '--with-runtime',
                                         '--unit', unit)
            self.assertEqual(status, 0, err)
            unit_dir = os.path.join(out, unit)
            with open(os.path.join(unit_dir, unit + '.pb.c')) as handle:
                text = handle.read()
            self.assertIn('PB_VALIDATE_FILTER_DROP_CTX(ctx, "%s", ' % entry, text)
            self.assertNotIn('(void)ctx;\n    if (!pb_filter_read_any', text)
            main = os.path.join(unit_dir, 'main_ctx.c')
            with open(main, 'w') as handle:
                handle.write('#include <stdio.h>\n'
                             '#include "%s.pb.h"\n'
                             'void filter_error(void *ctx, const char *msg) { printf("[%%s] %%s", (const char *)ctx, msg); }\n'
                             'int main(void) {\n'
                             '    static const uint8_t bad[] = { %s };\n'
                             '    char link_a[] = "link-a", link_b[] = "link-b";\n'
                             '    printf("udp=%%d tcp=%%d\\n", %s_udp(link_a, bad, sizeof(bad)),\n'
                             '           %s_tcp(link_b, bad, sizeof(bad), true));\n'
                             '    return 0;\n'
                             '}\n' % (unit, packet, entry, entry))
            sources = [os.path.join(unit_dir, f) for f in os.listdir(unit_dir) if f.endswith('.c')]
            for extra in ([], ['-DPB_VALIDATE_DEBUG']):
                exe = os.path.join(unit_dir, 'ctx%s.exe' % len(extra))
                build = subprocess.run(cc + ['-std=c99', '-Wall', '-Wextra', '-Werror', '-I', unit_dir,
                                             '-include', logger, '-o', exe] + extra + sources,
                                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
                self.assertEqual(build.returncode, 0, build.stdout[-3000:])
                run = subprocess.run([exe], stdout=subprocess.PIPE, universal_newlines=True)
                self.assertIn('[link-a] ' + expected, run.stdout)
                self.assertIn('[link-b] ' + expected, run.stdout)
                self.assertIn('udp=-1 tcp=-1', run.stdout)
                if 'validation failed' in expected or unit == 'plain':
                    # Every violated rule reaches the same (ctx, msg) logger, one line each, in
                    # debug builds only: the root-message filter and the protocol filter's checks.
                    rules = [line for line in run.stdout.splitlines() if rule_ids[unit] in line]
                    if not extra:
                        # Release: the field and the line of the failed check, no rule id or text.
                        self.assertEqual(rules, [], run.stdout)
                        where = [line for line in run.stdout.splitlines() if '_validate.c:' in line]
                        self.assertEqual(len(where), 2, run.stdout)
                        # Every detail line carries the class of its drop.
                        self.assertTrue(all(']' in w and '[validation] ' in w for w in where), run.stdout)
                        self.assertIn('level' if unit == 'plain' else 'body', where[0])
                        continue
                    self.assertEqual(len(rules), 2, run.stdout)
                    # Both filters run as arguments of one printf: C leaves their order open (gcc
                    # evaluates right to left), so check the set of links, not the order.
                    self.assertEqual(sorted(r.split(' ', 1)[0] for r in rules), ['[link-a]', '[link-b]'],
                                     run.stdout)
                    self.assertIn('level' if unit == 'plain' else 'body', rules[0])
            # No hook defined: ctx is unused everywhere, and that is not a warning.
            self.compile_each(cc, ['-std=c99', '-Wall', '-Wextra', '-Werror', '-I', unit_dir],
                              [os.path.join(unit_dir, unit + '.pb.c')])

    def test_refresh_schema_after_proto_edit(self):
        root = os.path.join(self.tmp, 'protos')
        shutil.copytree(FIXTURES, root)
        plugins = os.path.join(self.tmp, 'plugins')
        status, _, err = run_backend('install-studio', '--plugins-dir', plugins, '--protos-root', root)
        self.assertEqual(status, 0, err)
        status, result, err = run_backend('refresh-schema', '--plugins-dir', plugins)
        self.assertEqual(status, 0, err)
        self.assertFalse(result['changed'])

        with open(os.path.join(root, 'telemetry', 'common.proto'), 'a') as handle:
            handle.write('\nmessage AddedLater { uint32 x = 1; }\n')
        status, result, err = run_backend('refresh-schema', '--plugins-dir', plugins)
        self.assertEqual(status, 0, err)
        self.assertTrue(result['changed'])
        with open(os.path.join(plugins, 'nanopb', 'schema.luadata')) as handle:
            self.assertIn('demo.common.AddedLater', handle.read())
        status, result, err = run_backend('refresh-schema', '--plugins-dir', plugins)
        self.assertFalse(result['changed'])

    def big_message_layout(self):
        root = os.path.join(self.tmp, 'protos')
        self.write_tree(root, {'big/big.proto':
                               'syntax = "proto3";\npackage big;\nimport "nanopb.proto";\n'
                               'message Small { uint32 a = 1; }\n'
                               'message Blob { uint32 a = 1; bytes data = 9 [(nanopb).max_size = 70000]; }\n'})
        return root

    def test_gen_c_says_when_pb_field_32bit_is_needed(self):
        root = self.big_message_layout()
        out = os.path.join(self.tmp, 'out')
        status, result, err = run_backend('gen-c', '--protos-root', root, '--out', out, '--no-validate')
        self.assertEqual(status, 0, err)
        self.assertEqual(result['units'][0]['needs_field_32bit'], ['messages of 64 kB or more: big_Blob'])
        self.assertFalse(result['units'][0]['field_32bit_enabled_in_pb_h'])
        self.assertIn('needs PB_FIELD_32BIT', result['summary'])
        self.assertIn('-DPB_FIELD_32BIT', result['summary'])

    def test_gen_c_with_runtime_enables_pb_field_32bit(self):
        root = self.big_message_layout()
        out = os.path.join(self.tmp, 'out')
        status, result, err = run_backend('gen-c', '--protos-root', root, '--out', out, '--with-runtime')
        self.assertEqual(status, 0, err)
        self.assertTrue(result['units'][0]['field_32bit_enabled_in_pb_h'])
        self.assertIn('enabled in the copied pb.h', result['summary'])
        unit_dir = os.path.join(out, 'big')
        with open(os.path.join(unit_dir, 'pb.h')) as handle:
            self.assertIn('\n#define PB_FIELD_32BIT 1\n', handle.read())
        cc = find_cc()
        if cc:
            # Without PB_FIELD_32BIT this fails with FIELDINFO_DOES_NOT_FIT_width4_field9.
            sources = [os.path.join(unit_dir, f) for f in os.listdir(unit_dir) if f.endswith('.c')]
            self.compile_each(cc, ['-std=c99', '-I', unit_dir], sources)

    def test_no_units_says_what_to_enter(self):
        status, _, err = run_backend('gen-c', '--protos-root', self.tmp, '--out', os.path.join(self.tmp, 'out'))
        self.assertEqual(status, 1)
        self.assertIn('enter the folder that holds your .proto files', err)

    def test_stale_port_map_does_not_block_loading(self):
        unit = self.vendored_layout()
        plugins = os.path.join(self.tmp, 'plugins')
        stale = 'udp:5000=proto.messages.BaseMessage'
        status, result, err = run_backend('install-dissector', '--protos-root', unit, '--plugins-dir', plugins,
                                          '--port-map', stale + ',udp:5001=ron.Ron', '--drop-stale-ports')
        self.assertEqual(status, 0, err)
        self.assertTrue(result['ports_pruned'])
        self.assertEqual(result['port_map'], 'udp:5001=ron.Ron')
        self.assertIn('proto.messages.BaseMessage', result['summary'])
        with open(os.path.join(plugins, 'nanopb', 'ports.luadata')) as handle:
            self.assertNotIn('BaseMessage', handle.read())

    def test_install_studio_once_sets_up_every_feature(self):
        unit = self.vendored_layout()
        root = os.path.dirname(unit)
        plugins = os.path.join(self.tmp, 'plugins')
        status, result, err = run_backend('install-studio', '--plugins-dir', plugins, '--protos-root', root)
        self.assertEqual(status, 0, err)
        self.assertEqual(result['protocols'], ['PROTOCOLVALID'])
        self.assertTrue(os.path.isfile(os.path.join(plugins, 'nanopb', 'schema.luadata')))
        from wireshark import read_lua_config
        config = read_lua_config(os.path.join(plugins, 'nanopb', 'studio_config.luadata'))
        self.assertEqual(config['protos_root'], root)
        self.assertEqual(config['optimize'], '')

    def test_install_studio_optimize_only_when_given(self):
        """--optimize O2 is saved for Generate C only by the install that names it: a later
        install without it turns it off. The other options (includes, gate) are kept; the
        older first_include setting becomes c_include."""

        from wireshark import read_lua_config
        plugins = os.path.join(self.tmp, 'plugins')
        config_path = os.path.join(plugins, 'nanopb', 'studio_config.luadata')
        status, _, err = run_backend('install-studio', '--plugins-dir', plugins, '--optimize=-O2',
                                     '--h-include', 'types.h', '--compile-if', 'CONFIG_COMPILE_FILTER',
                                     '--first-include', 'filter_source_include.h')
        self.assertEqual(status, 0, err)
        config = read_lua_config(config_path)
        self.assertEqual((config['optimize'], config['c_include'], config['h_include']),
                         ('O2', 'filter_source_include.h', 'types.h'))
        self.assertNotIn('first_include', config)
        status, _, err = run_backend('install-studio', '--plugins-dir', plugins)
        self.assertEqual(status, 0, err)
        config = read_lua_config(config_path)
        self.assertEqual(config['optimize'], '')
        self.assertEqual((config['c_include'], config['h_include'], config['compile_if']),
                         ('filter_source_include.h', 'types.h', 'CONFIG_COMPILE_FILTER'))
        status, _, err = run_backend('install-studio', '--plugins-dir', plugins, '--optimize', 'fast')
        self.assertEqual(status, 1)
        self.assertIn('give a GCC level', err)

    def test_same_message_name_in_two_protocols(self):
        root = os.path.join(self.tmp, 'protos')
        for name, body in (('a', 'uint32 x = 1;'), ('b', 'string y = 1; uint32 z = 2;')):
            os.makedirs(os.path.join(root, name))
            with open(os.path.join(root, name, name + '.proto'), 'w') as handle:
                handle.write('syntax = "proto3";\npackage same;\nmessage Msg { %s }\n' % body)
        status, result, err = run_backend('install-dissector', '--protos-root', root,
                                          '--plugins-dir', os.path.join(self.tmp, 'plugins'), '--port-map', '')
        self.assertEqual(status, 0, err)
        self.assertEqual(result['shared_names'], ['same.Msg'])
        self.assertIn('same.Msg', result['summary'])

    @unittest.skipUnless(sys.platform == 'win32', 'the plugin launcher only uses PATH on Windows')
    def test_gen_c_ignores_a_different_python_on_path(self):
        fake = os.path.join(self.tmp, 'fake')
        os.makedirs(fake)
        with open(os.path.join(fake, 'python.bat'), 'w') as handle:
            handle.write('@echo Could not import protobuf 1>&2\n@exit /b 1\n')
        path = os.environ['PATH']
        os.environ['PATH'] = fake + os.pathsep + path
        try:
            status, _, err = run_backend('gen-c', '--protos-root', FIXTURES, '--unit', 'telemetry',
                                         '--out', os.path.join(self.tmp, 'out'))
        finally:
            os.environ['PATH'] = path
        self.assertEqual(status, 0, err)

    def test_errors(self):
        status, _, err = run_backend('gen-c', '--protos-root', FIXTURES, '--unit', 'nope', '--out', self.tmp)
        self.assertEqual(status, 1)
        self.assertIn('unknown unit(s) nope', err)
        status, _, err = run_backend('install-dissector', '--protos-root', FIXTURES, '--plugins-dir', self.tmp,
                                     '--port-map', 'udp:5000=no.Such')
        self.assertEqual(status, 1)
        self.assertIn('not in the schema', err)
        status, _, err = run_backend('gen-data', '--protos-root', FIXTURES, '--out', self.tmp, '--formats', 'pcap')
        self.assertEqual(status, 1)
        self.assertIn('unknown format', err)

    def test_install_studio_self_contained(self):
        config_path = os.path.join(self.tmp, 'nanopb', 'studio_config.luadata')
        os.makedirs(os.path.dirname(config_path))
        with open(config_path, 'w') as handle:
            handle.write('return {\n  protos_root = "C:\\\\my \\"protos\\"",\n  port_map = "udp:1=a.B",\n}\n')
        status, result, err = run_backend('install-studio', '--plugins-dir', self.tmp)
        self.assertEqual(status, 0, err)
        for name in ('nanopb_studio.lua', 'nanopb_any_dissector.lua'):
            self.assertTrue(os.path.isfile(os.path.join(self.tmp, name)))
        project = os.path.join(self.tmp, 'nanopb', 'project')
        for rel in ('pb.h', 'validate/runtime/pb_validate.c', 'validate/runtime/pb_filter_macros.h',
                    'generator/nanopb_generator.py', 'generator/proto/nanopb.proto',
                    'validate/nanopb_validate/validate_proto/validate.proto', 'validate/nanopb_validate/backend.py',
                    'validate/wireshark/nanopb_any_dissector.lua.src', 'INSTALL_INFO.json'):
            self.assertTrue(os.path.isfile(os.path.join(project, rel)), rel)
        lua_files = [f for _, _, files in os.walk(os.path.join(self.tmp, 'nanopb'))
                     for f in files if f.endswith('.lua')]
        self.assertEqual(lua_files, [])

        from wireshark import read_lua_config
        config = read_lua_config(config_path)
        self.assertEqual(config['project'], project)
        self.assertEqual(config['nanopb_root'], '')
        self.assertEqual(config['protos_root'], 'C:\\my "protos"')  # kept from before
        self.assertEqual(config['port_map'], 'udp:1=a.B')

        # The copy works on its own, without the checkout.
        out = os.path.join(self.tmp, 'out')
        run = subprocess.run([sys.executable, os.path.join(project, 'validate', 'nanopb_validate', 'backend.py'),
                              'gen-c', '--protos-root', FIXTURES, '--unit', 'envelope', '--out', out],
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
        self.assertTrue(run.stdout.rstrip().endswith('__EXIT__=0'), run.stdout)
        self.assertEqual(sorted(os.listdir(os.path.join(out, 'envelope'))),
                         ['envelope.pb.c', 'envelope.pb.h', 'envelope_validate.c', 'envelope_validate.h'])

    def test_install_studio_dev(self):
        status, result, err = run_backend('install-studio', '--plugins-dir', self.tmp, '--dev')
        self.assertEqual(status, 0, err)
        from backend import DEFAULT_NANOPB_ROOT
        from wireshark import read_lua_config
        config = read_lua_config(os.path.join(self.tmp, 'nanopb', 'studio_config.luadata'))
        self.assertEqual(config['nanopb_root'], DEFAULT_NANOPB_ROOT)


if __name__ == '__main__':
    unittest.main()
