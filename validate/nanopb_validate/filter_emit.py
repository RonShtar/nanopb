"""C emission for packet filters: per-entrypoint filters (FilterEmitter, spliced into
nanopb's .pb.c/.h) and protocol filters (ProtocolFilterEmitter, <name>_filter.c/.h).
"""

from __future__ import unicode_literals

import os
import sys


# nanopb's generator (read-only, from the checkout this tool lives in) does the
# descriptor parsing, option handling and naming styles; env.setup() puts it
# on sys.path and builds nanopb_pb2 and our validate_pb2.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import env  # noqa: E402
env.setup()

import nanopb_api as nanopb  # noqa: E402  (everything used from nanopb is listed there)
import c_layout  # noqa: E402

Globals = nanopb.Globals
from filter_model import (DROP_DECODE, DROP_VALIDATION, drop_reason,  # noqa: E402
                          ANY_FQN, GeneratorError, RET_ALLOW, RET_REJECT, Route, Strategy,  # noqa: E402
                          drop_line, ir_message_for_fqn,
                          strip_proto_ext, type_url_hash, validator_func_name)


# ---------------------------------------------------------------------------
#                              C emission
# ---------------------------------------------------------------------------


def reject_lines(indent, public_name, reason, recheck=None, decoded=None):
    """Drop a packet: the drop line (every build), then why (PB_VALIDATE_FILTER_REASONS,
    see pb_validate.h), then `return -1;`.

    recheck=(validator, message expression): the validator ran with NULL violations
    (the fast pass); it runs again with a violations buffer, only for this dropped
    packet, and every violated rule is logged with its field path.
    decoded=(stream, size expression): pb_decode failed; nanopb's error and the byte
    it stopped at are logged.
    """
    kind = DROP_VALIDATION if recheck else DROP_DECODE
    text = drop_reason(reason, kind)
    yield drop_line(indent, public_name, reason, kind)
    if recheck:
        validator, target = recheck
        yield '#ifdef PB_VALIDATE_FILTER_REASONS\n'
        yield '%s{\n' % indent
        yield '#ifdef PB_VALIDATE_FILTER_STATIC_BUFFERS\n'
        yield '%s    static pb_violations_t violations;\n' % indent
        yield '#else\n'
        yield '%s    pb_violations_t violations;\n' % indent
        yield '#endif\n'
        yield '%s    pb_violations_init(&violations);\n' % indent
        yield '%s    (void)%s(%s, &violations);\n' % (indent, validator, target)
        yield '%s    pb_validate_filter_report(ctx, "%s", &violations);\n' % (indent, text)
        yield '%s}\n' % indent
        yield '#endif\n'
    if decoded:
        stream, size = decoded
        yield '#ifdef PB_VALIDATE_FILTER_REASONS\n'
        yield '%spb_validate_filter_decode_error(ctx, "%s", &%s, %s);\n' % (indent, text, stream, size)
        yield '#endif\n'
    yield '%sreturn %s;\n' % (indent, RET_REJECT)


class FilterEmitter(object):
    """Render a :class:`FilterSpec` as C.

    Deliberately dependency-free: it receives a fully resolved spec and never
    inspects descriptors, the nanopb IR, or the command line.
    """

    def __init__(self, spec):
        self.spec = spec

    # -- header (.pb.h, insertion point "eof") ------------------------------

    def header_lines(self):
        spec = self.spec
        yield '\n'
        yield '#ifdef __cplusplus\n'
        yield 'extern "C" {\n'
        yield '#endif\n\n'

        yield '/* Packet filter for %s (%s dispatch).\n' % (spec.entry.fqn, spec.strategy)
        yield ' * Decodes, identifies and validates an untrusted buffer, and reports\n'
        yield ' * whether it may be handed on to the application.\n'
        yield ' */\n\n'

        yield '/**\n'
        yield ' * @brief Decode and validate a UDP datagram carrying %s.\n' % spec.entry.fqn
        yield ' *\n'
        yield ' * @param ctx           Your context, handed to the drop log (PB_VALIDATE_FILTER_LOG_CTX); may be NULL.\n'
        yield ' * @param packet        Pointer to the received datagram.\n'
        yield ' * @param packet_size   Length of the datagram in bytes.\n'
        yield ' * @return 0 to allow the packet, -1 to reject it.\n'
        yield ' */\n'
        yield '%s;\n\n' % spec.udp_signature

        yield '/**\n'
        yield ' * @brief Decode and validate a stream message carrying %s.\n' % spec.entry.fqn
        yield ' *\n'
        yield ' * @param ctx           Your context, handed to the drop log (PB_VALIDATE_FILTER_LOG_CTX); may be NULL.\n'
        yield ' * @param packet        Pointer to one complete framed message.\n'
        yield ' * @param packet_size   Length of the message in bytes.\n'
        yield ' * @param is_to_server  True if the direction is client -> server.\n'
        yield ' * @return 0 to allow the packet, -1 to reject it.\n'
        yield ' */\n'
        yield '%s;\n' % spec.tcp_signature

        yield '\n#ifdef __cplusplus\n'
        yield '} /* extern "C" */\n'
        yield '#endif\n'

    # -- includes (.pb.c, insertion point "includes") -----------------------

    def include_lines(self, protofile, options):
        """Includes the filter body needs, injected at the `includes` marker."""
        # options.libformat carries no trailing newline (it defaults to
        # '#include <%s>'), so each include has to be terminated explicitly.
        try:
            yield options.libformat % 'pb_decode.h'
        except TypeError:
            # no %s specified - use whatever was passed in as options.libformat
            yield options.libformat
        yield '\n'

        yield '#include "%s_validate.h"\n' % strip_proto_ext(protofile.fdesc.name)
        for header in self.spec.extra_headers:
            yield '#include "%s"\n' % header

    # -- source (.pb.c, insertion point "eof") ------------------------------

    def _reject_lines(self, indent, reason, recheck=None, decoded=None):
        """The drop line, then (PB_VALIDATE_FILTER_REASONS) why, then `return RET_REJECT;`.

        recheck=(validator, message expression): the validator ran with NULL
        violations; it runs again with a buffer, and every violated rule is logged.
        decoded=(stream, size expression): pb_decode failed; nanopb's error and
        the byte it stopped at are logged.
        """
        for line in reject_lines(indent, self.spec.public_name, reason, recheck, decoded):
            yield line

    def source_lines(self):
        spec = self.spec

        yield '\n'
        yield '/* ---------------------------------------------------------------------\n'
        yield ' * Packet filter for %s\n' % spec.entry.fqn
        yield ' * Strategy: %s\n' % self._strategy_comment()
        yield ' * Policy:   unknown or undecodable input is rejected.\n'
        yield ' * --------------------------------------------------------------------- */\n'
        yield '\n'

        yield '%s\n' % spec.core_signature
        yield '{\n'
        yield '    pb_istream_t stream = pb_istream_from_buffer(packet, packet_size);\n'
        for line in self._decode_buffer('    ', spec.entry.ctype, 'envelope'):
            yield line
        yield '    (void)ctx;\n'
        yield '\n'
        yield '    if (!pb_decode(&stream, &%s, &envelope)) {\n' % spec.entry.msgdesc
        for line in self._reject_lines('        ', 'failed to decode %s' % spec.entry.fqn,
                                       decoded=('stream', 'packet_size')):
            yield line
        yield '    }\n'
        yield '\n'

        if spec.entry.validator_func:
            yield '    /* Validate the entrypoint before looking at its payload. */\n'
            yield '    if (!%s(&envelope, NULL)) {\n' % spec.entry.validator_func
            for line in self._reject_lines('        ', 'entrypoint validation failed',
                                           recheck=(spec.entry.validator_func, '&envelope')):
                yield line
            yield '    }\n'
            yield '\n'
        else:
            yield '    /* %s declares no validation rules; decoding is the whole check. */\n' % spec.entry.fqn
            yield '\n'

        if spec.strategy == Strategy.SINGLE:
            for line in self._single_dispatch():
                yield line
        elif spec.strategy == Strategy.ONEOF:
            for line in self._oneof_dispatch():
                yield line
        else:
            for line in self._any_dispatch():
                yield line

        yield '}\n'
        yield '\n'

        for line in self._wrappers():
            yield line

    def _strategy_comment(self):
        spec = self.spec
        if spec.strategy == Strategy.SINGLE:
            return 'every packet is decoded and validated as %s' % spec.entry.fqn
        if spec.strategy == Strategy.ONEOF:
            return ('dispatch on %s across %d oneof arm(s)'
                    % (spec.dispatch_expr, len(spec.routes)))
        return ('dispatch on google.protobuf.Any type_url across %d allowed type(s)'
                % len(spec.routes))

    @staticmethod
    def _decode_buffer(indent, ctype, name):
        """Declare the struct a packet is decoded into.

        pb_decode() initializes every field itself, so no _init_zero copy is
        needed. PB_VALIDATE_FILTER_STATIC_BUFFERS moves the struct out of the
        stack (smaller stack, but the filter is then not reentrant).
        """
        yield '#ifdef PB_VALIDATE_FILTER_STATIC_BUFFERS\n'
        yield '%sstatic %s %s;\n' % (indent, ctype, name)
        yield '#else\n'
        yield '%s%s %s;\n' % (indent, ctype, name)
        yield '#endif\n'

    def _single_dispatch(self):
        yield '    return %s;\n' % RET_ALLOW

    def _oneof_dispatch(self):
        spec = self.spec
        yield '    switch (%s) {\n' % spec.dispatch_expr
        for route in spec.routes:
            yield '        case %s: /* %s */\n' % (route.case_label, route.comment)
            if route.kind == Route.ONEOF_MESSAGE and route.target.validator_func and \
                    not spec.entry.validator_func:
                yield '            if (!%s(&%s, NULL)) {\n' % (
                    route.target.validator_func, route.access)
                for line in self._reject_lines('                ', '%s validation failed' % route.comment,
                                               recheck=(route.target.validator_func, '&' + route.access)):
                    yield line
                yield '            }\n'
            yield '            return %s;\n' % RET_ALLOW
            yield '\n'
        yield '        default:\n'
        yield '            /* No arm set, or an arm this build does not know. */\n'
        for line in self._reject_lines('            ', 'no oneof arm set, or an arm this build does not know'):
            yield line
        yield '    }\n'

    def _any_dispatch(self):
        spec = self.spec
        access = spec.dispatch_expr

        if spec.presence_expr:
            yield '    if (!%s) {\n' % spec.presence_expr
            for line in self._reject_lines('        ', 'no payload carried'):
                yield line
            yield '    }\n'
            yield '\n'

        yield '    {\n'
        yield '        const char *type_url = %s.type_url;\n' % access
        yield '        const char *cursor;\n'
        yield '        uint32_t type_hash = 0;\n'
        yield '\n'
        yield '        if (type_url[0] == \'\\0\') {\n'
        for line in self._reject_lines('            ', 'unidentified payload (empty type_url)'):
            yield line
        yield '        }\n'
        yield '\n'
        yield '        /* Cheap rolling hash so the switch below is a jump table; the\n'
        yield '         * strcmp inside each case is what actually decides identity. */\n'
        yield '        for (cursor = type_url; *cursor != \'\\0\'; cursor++) {\n'
        yield '            type_hash = type_hash * 31u + (uint32_t)(uint8_t)*cursor;\n'
        yield '        }\n'
        yield '\n'
        yield '        switch (type_hash) {\n'

        for route in spec.routes:
            target = route.target
            yield '            case %s: /* %s */\n' % (route.case_label, route.type_url)
            yield '                if (strcmp(type_url, "%s") == 0) {\n' % route.type_url
            for line in self._decode_buffer('                    ', target.ctype, 'payload'):
                yield line
            yield '                    pb_istream_t payload_stream = pb_istream_from_buffer(\n'
            yield '                        %s.value.bytes, %s.value.size);\n' % (access, access)
            yield '\n'
            yield '                    if (!pb_decode(&payload_stream, &%s, &payload)) {\n' % target.msgdesc
            for line in self._reject_lines('                        ', 'failed to decode payload for %s' % route.type_url,
                                           decoded=('payload_stream', '%s.value.size' % access)):
                yield line
            yield '                    }\n'
            if target.validator_func:
                yield '                    if (!%s(&payload, NULL)) {\n' % target.validator_func
                for line in self._reject_lines('                        ', '%s payload validation failed' % route.type_url,
                                               recheck=(target.validator_func, '&payload')):
                    yield line
                yield '                    }\n'
            yield '                    return %s;\n' % RET_ALLOW
            yield '                }\n'
            yield '                break;\n'
            yield '\n'

        yield '            default:\n'
        yield '                break;\n'
        yield '        }\n'
        yield '    }\n'
        yield '\n'
        yield '    /* type_url is not on the allow-list. */\n'
        for line in self._reject_lines('    ', 'type_url not on the allow-list'):
            yield line

    def _wrappers(self):
        """Transport shims over the transport-independent core."""
        spec = self.spec
        yield '%s\n' % spec.udp_signature
        yield '{\n'
        yield '    return %s_filter_core(ctx, packet, packet_size);\n' % spec.symbol_prefix
        yield '}\n'
        yield '\n'
        yield '%s\n' % spec.tcp_signature
        yield '{\n'
        yield '    (void)is_to_server;\n'
        yield '    return %s_filter_core(ctx, packet, packet_size);\n' % spec.symbol_prefix
        yield '}\n'


class ProtocolFilterEmitter(object):
    """Emit NAME_filter.h / NAME_filter.c for every message of a protocol."""

    def __init__(self, name, hub, index, messages, pb_headers, validate_headers, public_name=None):
        self.name = name
        # --filter-name NAME: exactly NAME_udp / _tcp; without it <name>_filter_udp / _tcp.
        self.public_name = public_name or (name + '_filter')
        self.hub = hub                  # ProtoFile that knows every message of the request
        self.index = index              # DescriptorIndex
        self.messages = messages        # protocol message FQNs, in declaration order
        self.pb_headers = pb_headers
        self.validate_headers = validate_headers
        self.any_ir = ir_message_for_fqn(hub, ANY_FQN)
        if self.any_ir is None:
            raise GeneratorError(
                "--protocol-filter=%s: the packet is a google.protobuf.Any, so "
                "google/protobuf/any.proto must be generated in the same invocation."
                % name)
        self._check_any_storage()
        self._holds_any = {}

    # -- model ----------------------------------------------------------------

    def _check_any_storage(self):
        fields = dict((f.name, f) for f in self.any_ir.fields)
        for name in ('type_url', 'value'):
            if fields[name].allocation != 'STATIC':
                raise GeneratorError(
                    "--protocol-filter needs static storage for google.protobuf.Any.%s; "
                    "give it a max_size in google/protobuf/any.options." % name)

    def ir(self, ctype):
        return self.hub.dependencies.get(str(ctype))

    def is_any(self, field):
        return self.ir(field.ctype) is self.any_ir

    @staticmethod
    def plain_fields(msg):
        for field in msg.fields:
            if field.pbtype == 'oneof':
                for member in field.fields:
                    yield field, member
            else:
                yield None, field

    def holds_any(self, msg, active=()):
        """Does `msg` contain an Any anywhere (sub-messages included)?"""
        key = str(msg.name)
        if key in self._holds_any:
            return self._holds_any[key]
        if key in active:
            return False  # recursion: the other path through it decides
        found = False
        for _, field in self.plain_fields(msg):
            if field.pbtype not in ('MESSAGE', 'MSG_W_CB'):
                continue
            sub = self.ir(field.ctype)
            if sub is self.any_ir or (sub is not None and self.holds_any(sub, active + (key,))):
                found = True
                break
        self._holds_any[key] = found
        return found

    def ctype(self, msg):
        return Globals.naming_style.type_name(msg.name)

    # -- emission -------------------------------------------------------------

    def header(self):
        guard = 'PB_PROTOCOL_FILTER_%s_H_INCLUDED' % self.name.upper()
        yield '/* Packet filter for protocol %s, generated by nanopb-validate --protocol-filter. */\n' % self.name
        yield '#ifndef %s\n#define %s\n\n' % (guard, guard)
        yield c_layout.lib_include('pb.h') + '\n'
        yield '#ifdef __cplusplus\nextern "C" {\n#endif\n\n'
        what = (' * The packet is a google.protobuf.Any; its type_url selects one of the\n'
                ' * %d messages of the protocol, which is decoded and validated. Every Any\n'
                ' * inside it is resolved the same way, up to PB_VALIDATE_FILTER_MAX_ANY_DEPTH\n'
                ' * levels. Unknown type_urls are rejected, and every drop is logged through\n'
                ' * PB_VALIDATE_FILTER_DROP.\n' % len(self.messages))
        yield '/**\n'
        yield ' * @brief Decode and validate one %s UDP datagram.\n' % self.name
        yield ' *\n'
        yield what
        yield ' *\n'
        yield ' * @param ctx           Your context, handed to the drop log (PB_VALIDATE_FILTER_LOG_CTX); may be NULL.\n'
        yield ' * @param packet        Pointer to the received datagram.\n'
        yield ' * @param packet_size   Length of the datagram in bytes.\n'
        yield ' * @return 0 to allow the packet, -1 to drop it.\n'
        yield ' */\n'
        yield 'int %s_udp(void *ctx, const uint8_t *packet, size_t packet_size);\n\n' % self.public_name
        yield '/**\n'
        yield ' * @brief Decode and validate one %s message received over TCP.\n' % self.name
        yield ' *\n'
        yield what
        yield ' *\n'
        yield ' * @param ctx           Your context, handed to the drop log (PB_VALIDATE_FILTER_LOG_CTX); may be NULL.\n'
        yield ' * @param packet        Pointer to one complete framed message.\n'
        yield ' * @param packet_size   Length of the message in bytes.\n'
        yield ' * @param is_to_server  True if the direction is client -> server.\n'
        yield ' * @return 0 to allow the message, -1 to drop it.\n'
        yield ' */\n'
        yield 'int %s_tcp(void *ctx, const uint8_t *packet, size_t packet_size, bool is_to_server);\n\n' % self.public_name
        yield '#ifdef __cplusplus\n} /* extern "C" */\n#endif\n\n'
        yield '#endif /* %s */\n' % guard

    def _reject(self, indent, reason):
        yield drop_line(indent, self.public_name, reason)
        yield '%sreturn %s;\n' % (indent, RET_REJECT)

    def _walk(self, msg, prefix, indent, level=0, active=()):
        """Statements that resolve every google.protobuf.Any inside `msg`, written
        inline: `prefix` is how the message is reached ("payload->", "payload->body.frame.").
        Sub-messages are walked in place (a static struct cannot contain itself), so
        the only recursion is through <unit>_check_any, one level per Any."""
        if str(msg.name) in active:
            raise GeneratorError('--protocol-filter: %s contains itself without an Any in between'
                                 % msg.name)
        active = active + (str(msg.name),)
        lines = []
        for field in msg.fields:
            if field.pbtype == 'oneof':
                arms = []
                for member in field.fields:
                    sub = self.ir(member.ctype) if member.pbtype in ('MESSAGE', 'MSG_W_CB') else None
                    if sub is None or not (sub is self.any_ir or self.holds_any(sub)):
                        continue
                    access = prefix + (member.name if field.anonymous else '%s.%s' % (field.name, member.name))
                    arms.append(['%s    case %s_%s_tag:\n' % (indent, msg.name, member.name)]
                                + self._visit(indent + '        ', member, access, level, active)
                                + ['%s        break;\n' % indent])
                if arms:
                    lines.append('%sswitch (%swhich_%s) {\n' % (indent, prefix, field.name))
                    for arm in arms:
                        lines += arm
                    lines.append('%s    default:\n%s        break;\n%s}\n' % (indent, indent, indent))
                continue
            if field.pbtype not in ('MESSAGE', 'MSG_W_CB'):
                continue
            sub = self.ir(field.ctype)
            if sub is None or not (sub is self.any_ir or self.holds_any(sub)):
                continue
            access = prefix + field.name
            if field.rules == 'OPTIONAL':
                lines.append('%sif (%shas_%s) {\n' % (indent, prefix, field.name))
                lines += self._visit(indent + '    ', field, access, level, active)
                lines.append('%s}\n' % indent)
            else:
                lines += self._visit(indent, field, access, level, active)
        return lines

    def _visit(self, indent, field, access, level, active):
        """Statements for one field that is an Any or holds one."""
        if field.allocation != 'STATIC':
            raise GeneratorError(
                "--protocol-filter: field '%s' of %s holds a google.protobuf.Any but has %s "
                "storage, which the filter cannot inspect. Give it max_size/max_count."
                % (field.name, field.struct_name, field.allocation.lower()))
        sub = self.ir(field.ctype)
        if field.rules == 'REPEATED':
            count = '%s_count' % access
        elif field.rules == 'FIXARRAY':
            count = '(pb_size_t)(sizeof(%s) / sizeof(%s[0]))' % (access, access)
        else:
            count = None
        item = access if count is None else '%s[i%d]' % (access, level)
        inner = indent if count is None else indent + '        '
        if sub is self.any_ir:
            body = ['%sif (%s_check_any_field(ctx, &%s, depth + 1) != 0) return %s;\n'
                    % (inner, self.name, item, RET_REJECT)]
        else:
            body = self._walk(sub, item + '.', inner, level + 1, active)
        if count is None:
            return body
        return (['%s{\n' % indent,
                 '%s    pb_size_t i%d;\n' % (indent, level),
                 '%s    for (i%d = 0; i%d < %s; i%d++) {\n' % (indent, level, level, count, level)]
                + body + ['%s    }\n' % indent, '%s}\n' % indent])

    def _protocol_irs(self):
        result = []
        for fqn in self.messages:
            msg = ir_message_for_fqn(self.hub, fqn)
            if msg is not None:
                result.append((fqn, msg))
        return result

    def _check_names(self, irs):
        """<unit>_check_<Message> for every message, unique within the file."""
        names, taken = {}, set(['%s_check_any' % self.name, '%s_check_any_field' % self.name])
        for fqn, msg in irs:
            ctype = self.ctype(msg)
            label = '%s_check_%s' % (self.name, ctype[len(self.name) + 1:]
                                     if ctype.startswith(self.name + '_') else ctype)
            base, n = label, 2
            while label in taken:
                label, n = '%s_%d' % (base, n), n + 1
            taken.add(label)
            names[fqn] = label
        return names

    def _decode_and_validate(self, fqn, msg, target):
        """pb_decode `value` into `target` (a pointer expression), then run the validator."""
        reason = '%s validation failed' % fqn
        yield '    pb_istream_t stream = pb_istream_from_buffer(value, value_size);\n\n'
        yield '    if (!pb_decode(&stream, %s_fields, %s)) {\n' % (self.ctype(msg), target)
        for line in reject_lines('        ', self.public_name, 'cannot decode %s' % fqn,
                                 decoded=('stream', 'value_size')):
            yield line
        yield '    }\n'
        # The fast pass: pass/fail only. A dropped packet is validated again to say why.
        yield '    if (!%s(%s, NULL)) {\n' % (validator_func_name(msg), target)
        for line in reject_lines('        ', self.public_name, reason,
                                 recheck=(validator_func_name(msg), target)):
            yield line
        yield '    }\n'

    def _check_function(self, fqn, msg, check, holds_any):
        """The check function of one message (see the comment above them in the C)."""
        ctype = self.ctype(msg)
        signature = 'static int %s(void *ctx, const pb_byte_t *value, size_t value_size, int depth)\n' % check
        if not holds_any:
            yield '/** @brief Check one %s: pb_decode, then its validator. 0 allows, -1 drops. */\n' % fqn
            yield signature
            yield '{\n'
            yield '#ifdef PB_VALIDATE_FILTER_STATIC_BUFFERS\n'
            yield '    static %s msg;\n' % ctype
            yield '#else\n'
            yield '    %s msg;\n' % ctype
            yield '#endif\n'
            for line in self._decode_and_validate(fqn, msg, '&msg'):
                yield line
            yield '    (void)ctx;\n'
            yield '    (void)depth;\n'
            yield '    return %s;\n' % RET_ALLOW
            yield '}\n\n'
            return
        yield '/**\n'
        yield ' * @brief Check one %s, then the message in each of its google.protobuf.Any fields.\n' % fqn
        yield ' *\n'
        yield ' * It can arrive inside its own Any, so static buffers keep one struct per nesting level.\n'
        yield ' */\n'
        yield signature
        yield '{\n'
        yield '#ifdef PB_VALIDATE_FILTER_STATIC_BUFFERS\n'
        yield '    static %s levels[PB_VALIDATE_FILTER_MAX_ANY_DEPTH];\n' % ctype
        yield '    %s *msg = &levels[depth];\n' % ctype
        yield '#else\n'
        yield '    %s level;\n' % ctype
        yield '    %s *msg = &level;\n' % ctype
        yield '#endif\n'
        for line in self._decode_and_validate(fqn, msg, 'msg'):
            yield line
        yield '\n'
        for line in self._walk(msg, 'msg->', '    '):
            yield line
        yield '    return %s;\n' % RET_ALLOW
        yield '}\n\n'

    def source(self):
        name, public = self.name, self.public_name
        irs = self._protocol_irs()
        check_names = self._check_names(irs)
        nested = set(str(msg.name) for _, msg in irs if self.holds_any(msg))
        any_ctype = self.ctype(self.any_ir)

        yield '/* Packet filter for protocol %s, generated by nanopb-validate --protocol-filter. */\n' % name
        yield '#include "%s_filter.h"\n' % name
        yield c_layout.lib_include('pb_decode.h')
        for header in self.pb_headers:
            yield '#include "%s"\n' % header
        for header in self.validate_headers:
            yield '#include "%s"\n' % header
        yield '\n'
        yield '/**\n'
        yield ' * @name Packet filter %s_udp / %s_tcp\n' % (public, public)
        yield ' *\n'
        yield ' * A packet is a google.protobuf.Any. Its type_url names one of the %d messages\n' % len(irs)
        yield ' * below, which is decoded with pb_decode and checked by its validator. Every\n'
        yield ' * google.protobuf.Any inside it is checked the same way, up to\n'
        yield ' * PB_VALIDATE_FILTER_MAX_ANY_DEPTH levels. Anything else is dropped, and every\n'
        yield ' * drop is reported through PB_VALIDATE_FILTER_DROP.\n'
        yield ' */\n\n'

        if nested:
            yield 'static int %s_check_any_field(void *ctx, const %s *any, int depth);\n\n' % (name, any_ctype)
        for fqn, msg in irs:
            for line in self._check_function(fqn, msg, check_names[fqn], str(msg.name) in nested):
                yield line

        routes = sorted((type_url_hash(fqn), fqn) for fqn, _ in irs)
        width = max(len(fqn) for _, fqn in routes) + 4
        yield '/** @brief The messages a type_url can name, sorted by pb_filter_type_hash() for pb_filter_find_route(). */\n'
        yield 'static const pb_filter_route_t %s_routes[] = {\n' % name
        for value, fqn in routes:
            yield '    { 0x%08xu, %s%s },\n' % (value, ('"%s",' % fqn).ljust(width), check_names[fqn])
        yield '};\n\n'

        indent = ' ' * len('static int %s_check_any(' % name)
        yield '/** @brief The type_url is the opcode: it selects the message that checks value. */\n'
        yield 'static int %s_check_any(void *ctx, const char *type_url, size_t type_url_size,\n' % name
        yield '%sconst pb_byte_t *value, size_t value_size, int depth)\n' % indent
        yield '{\n'
        yield '    const pb_filter_route_t *route;\n\n'
        yield '    if (depth >= PB_VALIDATE_FILTER_MAX_ANY_DEPTH) {\n'
        for line in self._reject('        ', 'google.protobuf.Any nested too deep'):
            yield line
        yield '    }\n'
        yield ('    route = pb_filter_find_route(%s_routes, sizeof(%s_routes) / sizeof(%s_routes[0]),\n'
               % (name, name, name))
        yield '                                 type_url, type_url_size);\n'
        yield '    if (route == NULL) {\n'
        for line in self._reject('        ', 'type_url is not a message of this protocol'):
            yield line
        yield '    }\n'
        yield '    return route->check(ctx, value, value_size, depth);\n'
        yield '}\n\n'

        if nested:
            yield '/** @brief Check the message inside a google.protobuf.Any field of a decoded message. */\n'
            yield 'static int %s_check_any_field(void *ctx, const %s *any, int depth)\n' % (name, any_ctype)
            yield '{\n'
            yield ('    return %s_check_any(ctx, any->type_url, sizeof(any->type_url),\n'
                   '%sany->value.bytes, any->value.size, depth);\n'
                   % (name, ' ' * len('    return %s_check_any(' % name)))
            yield '}\n\n'

        yield 'int %s_udp(void *ctx, const uint8_t *packet, size_t packet_size)\n{\n' % public
        yield '    pb_filter_any_t any;\n\n'
        yield '    if (!pb_filter_read_any(packet, packet_size, &any)) {\n'
        for line in self._reject('        ', 'packet is not a google.protobuf.Any'):
            yield line
        yield '    }\n'
        yield '    return %s_check_any(ctx, any.type_url, any.type_url_size, any.value, any.value_size, 0);\n' % name
        yield '}\n\n'
        yield 'int %s_tcp(void *ctx, const uint8_t *packet, size_t packet_size, bool is_to_server)\n{\n' % public
        yield '    (void)is_to_server;\n    return %s_udp(ctx, packet, packet_size);\n}\n' % public


def protocol_messages(index, files):
    """FQNs of the messages a protocol filter accepts: every message of `files`
    except map entries and google.protobuf well-known types."""
    result = []
    for entry in index.by_fqn.values():
        if entry.filename not in files or entry.fqn.startswith('google.protobuf.'):
            continue
        if entry.desc.options.map_entry:
            continue
        result.append(entry.fqn)
    return result
