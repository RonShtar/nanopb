/* pb_validate.h: Runtime support for nanopb validation
 *
 * This file provides the public API for validating protobuf messages
 * against declarative constraints defined using custom options.
 */

#ifndef PB_VALIDATE_H_INCLUDED
#define PB_VALIDATE_H_INCLUDED

/* Version of this runtime. Generated code checks it and stops with an #error
 * when it is older than the generator that wrote it (copy pb_validate.h and
 * pb_validate.c from the same validate/runtime/ as the generator). */
#define PB_VALIDATE_RUNTIME_VERSION 5

#include "pb.h"
#include <stdbool.h>
#include <stddef.h>
#include <string.h> /* strlen/strncmp in pb_validate_string_inline */
#include <time.h>  /* For timestamp validation */

/* Where a check or a drop is: "radio_validate.c:42", the generated file and line
 * (a string literal, made at compile time: no run-time cost). Every violation keeps
 * it (pb_violation_t.where) and the filters' logs show it. -DPB_VALIDATE_NO_LOCATION
 * leaves it out. Compilers without __FILE_NAME__ (gcc before 12) give the path the
 * file was compiled with. */
#define PB_VALIDATE_STR_(x) #x
#define PB_VALIDATE_STR(x) PB_VALIDATE_STR_(x)
#ifndef PB_VALIDATE_WHERE
#if defined(PB_VALIDATE_NO_LOCATION)
#define PB_VALIDATE_WHERE NULL
#elif defined(__FILE_NAME__)
#define PB_VALIDATE_WHERE __FILE_NAME__ ":" PB_VALIDATE_STR(__LINE__)
#else
#define PB_VALIDATE_WHERE __FILE__ ":" PB_VALIDATE_STR(__LINE__)
#endif
#endif

#ifdef __cplusplus
extern "C"
{
#endif

/* Configuration options */
#ifndef PB_VALIDATE_MAX_VIOLATIONS
#define PB_VALIDATE_MAX_VIOLATIONS 16
#endif

#ifndef PB_VALIDATE_EARLY_EXIT
#define PB_VALIDATE_EARLY_EXIT 1
#endif

#ifndef PB_VALIDATE_MAX_PATH_LENGTH
#define PB_VALIDATE_MAX_PATH_LENGTH 128
#endif

#ifndef PB_VALIDATE_MAX_MESSAGE_LENGTH
#define PB_VALIDATE_MAX_MESSAGE_LENGTH 256
#endif

    /* Maximum simultaneous field/index nesting depth tracked while validating
     * (e.g. "a.b[2].c" is depth 3). This bounds a small fixed-size stack, not
     * a string buffer -- see pb_validate_context_t below. */
    #ifndef PB_VALIDATE_MAX_PATH_DEPTH
    #define PB_VALIDATE_MAX_PATH_DEPTH 16
    #endif

/* Build check. PB_VALIDATE_MAX_PATH_DEPTH, _MAX_PATH_LENGTH, _MAX_VIOLATIONS,
 * _MAX_MESSAGE_LENGTH, PB_VALIDATE_DEBUG and PB_FIELD_32BIT change the layout of
 * pb_violations_t and pb_validate_context_t. They are part of the link names of the
 * functions that read or write those structs, so code built with different values than
 * pb_validate.c (e.g. -DPB_VALIDATE_MAX_PATH_LENGTH=10 on the generated files only)
 * fails to link, naming the values, instead of corrupting memory at run time:
 *     undefined reference to `pb_violations_record_d1_l10_v16_m256_rel_f16'
 * Define them identically for every file that includes pb_validate.h, pb_validate.c too.
 * The values must be plain decimal numbers (16, not (8*2)). */
#define PB_VALIDATE_ABI_CAT_(a, b) a##b
#define PB_VALIDATE_ABI_CAT(a, b) PB_VALIDATE_ABI_CAT_(a, b)
#ifdef PB_VALIDATE_DEBUG
#define PB_VALIDATE_ABI_MODE _dbg
#else
#define PB_VALIDATE_ABI_MODE _rel
#endif
#ifdef PB_FIELD_32BIT
#define PB_VALIDATE_ABI_FIELD _f32
#else
#define PB_VALIDATE_ABI_FIELD _f16
#endif
/* nanopb's PB_NO_ERRMSG and PB_BUFFER_ONLY change pb_istream_t, which the generated filters
 * hand to pb_decode: _e0/_e1 (no errmsg / errmsg), _b1/_b0 (buffer only / callbacks). */
#ifdef PB_NO_ERRMSG
#define PB_VALIDATE_ABI_ERRMSG _e0
#else
#define PB_VALIDATE_ABI_ERRMSG _e1
#endif
#ifdef PB_BUFFER_ONLY
#define PB_VALIDATE_ABI_BUFFER _b1
#else
#define PB_VALIDATE_ABI_BUFFER _b0
#endif
#define PB_VALIDATE_ABI_TAG                                                                    \
    PB_VALIDATE_ABI_CAT(PB_VALIDATE_ABI_CAT(PB_VALIDATE_ABI_TAG_CORE, PB_VALIDATE_ABI_ERRMSG), \
                        PB_VALIDATE_ABI_BUFFER)
#define PB_VALIDATE_ABI_TAG_CORE                                                               \
    PB_VALIDATE_ABI_CAT(                                                                       \
        PB_VALIDATE_ABI_CAT(                                                                   \
            PB_VALIDATE_ABI_CAT(                                                               \
                PB_VALIDATE_ABI_CAT(PB_VALIDATE_ABI_CAT(_d, PB_VALIDATE_MAX_PATH_DEPTH),       \
                                    PB_VALIDATE_ABI_CAT(_l, PB_VALIDATE_MAX_PATH_LENGTH)),     \
                PB_VALIDATE_ABI_CAT(PB_VALIDATE_ABI_CAT(_v, PB_VALIDATE_MAX_VIOLATIONS),       \
                                    PB_VALIDATE_ABI_CAT(_m, PB_VALIDATE_MAX_MESSAGE_LENGTH))), \
            PB_VALIDATE_ABI_MODE),                                                             \
        PB_VALIDATE_ABI_FIELD)
#define PB_VALIDATE_ABI(name) PB_VALIDATE_ABI_CAT(name, PB_VALIDATE_ABI_TAG)
#define pb_violations_init PB_VALIDATE_ABI(pb_violations_init)
#define pb_violations_add PB_VALIDATE_ABI(pb_violations_add)
#define pb_validate_context_push_field PB_VALIDATE_ABI(pb_validate_context_push_field)
#define pb_validate_context_pop_field PB_VALIDATE_ABI(pb_validate_context_pop_field)
#define pb_validate_context_push_index PB_VALIDATE_ABI(pb_validate_context_push_index)
#define pb_validate_context_pop_index PB_VALIDATE_ABI(pb_validate_context_pop_index)
#define pb_violations_record PB_VALIDATE_ABI(pb_violations_record)
#define pb_violations_record_at PB_VALIDATE_ABI(pb_violations_record_at)
/* The numeric record passes where the check is (PB_VALIDATE_WHERE at the caller). */
#define pb_violations_record_numeric(ctx, constraint_id, base_message, actual, expected) \
    PB_VALIDATE_ABI(pb_violations_record_numeric_at)((ctx), (constraint_id), (base_message), (actual), \
                                                     (expected), PB_VALIDATE_WHERE)
#define pb_validate_context_prefix PB_VALIDATE_ABI(pb_validate_context_prefix)

    /* Violation structure representing a single validation error.
     *
     * field_path and (in PB_VALIDATE_DEBUG builds) message are owned copies,
     * materialized only at the moment a violation is recorded. This keeps
     * them valid for the lifetime of the pb_violations_t regardless of how
     * deep in nested/oneof/repeated validation the failure occurred. */
    typedef struct pb_violation_s
    {
        char field_path[PB_VALIDATE_MAX_PATH_LENGTH]; /* Dotted path to the field, e.g., "user.email" */
        const char *constraint_id; /* Constraint identifier, e.g., "string.max_len" (string literal) */
        const char *where;         /* The check that failed, e.g. "radio_validate.c:42" (literal; NULL: unknown) */
#ifdef PB_VALIDATE_DEBUG
        char message[PB_VALIDATE_MAX_MESSAGE_LENGTH]; /* Human-readable error message, may include values */
#else
        const char *message;       /* Human-readable error message (string literal) */
#endif
    } pb_violation_t;

    /* Violations collection structure */
    typedef struct pb_violations_s
    {
        pb_violation_t violations[PB_VALIDATE_MAX_VIOLATIONS];
        pb_size_t count; /* Number of violations recorded */
        bool truncated;  /* True if more violations were found than could be stored */
    } pb_violations_t;

    /* Initialize a violations structure */
    void pb_violations_init(pb_violations_t *violations);

    /* Add a violation to the collection. field_path and message are copied
     * (not retained by pointer), so the caller's buffers need not outlive
     * this call. */
    bool pb_violations_add(pb_violations_t *violations,
                           const char *field_path,
                           const char *constraint_id,
                           const char *message);

    /* Get the number of violations */
    static inline pb_size_t pb_violations_count(const pb_violations_t *violations)
    {
        return violations ? violations->count : 0;
    }

    /* Check if there are any violations */
    static inline bool pb_violations_has_any(const pb_violations_t *violations)
    {
        return pb_violations_count(violations) > 0;
    }

    /* One segment of the path currently being validated: either a field name
     * (string literal from generated code) or a repeated-item index. Pushing
     * and popping a segment is an O(1) struct store/decrement -- no string
     * work happens until (and unless) a violation is actually recorded. */
    typedef struct pb_validate_path_seg_s
    {
        const char *field_name; /* non-NULL: field-name segment */
        pb_size_t index;        /* valid iff field_name == NULL: array index segment */
    } pb_validate_path_seg_t;

    /* Validation context structure (internal use) */
    typedef struct pb_validate_context_s
    {
        pb_violations_t *violations;
        pb_validate_path_seg_t path_stack[PB_VALIDATE_MAX_PATH_DEPTH];
        pb_size_t path_depth;
        bool failed; /* a rule failed in this call (set even without a violations buffer) */
    } pb_validate_context_t;

        /* Convenience macros for generated validators
         *
         * These allow the code generator to emit compact, macro-based
         * validation code instead of repeating the same boilerplate in
         * every generated *_validate.c file, similar in spirit to the
         * PB_BIND macros used for field descriptors.
         */

    /* Begin / end of a validate function body.
     * Usage:
     *   bool pb_validate_Foo(const Foo *msg, pb_violations_t *violations)
     *   {
     *       PB_VALIDATE_BEGIN(ctx, Foo, msg, violations);
     *       ... field checks ...
     *       PB_VALIDATE_END(ctx, violations);
     *   }
     */
    /* violations_ptr may be NULL: the validator then only answers pass/fail
     * and skips all path bookkeeping (what the packet filters use). The
     * path stack is not cleared: path_depth says how much of it is valid. */
    #define PB_VALIDATE_BEGIN(ctx_var, MsgType, msg_ptr, violations_ptr)                                       \
        pb_validate_context_t ctx_var;                                                                         \
        ctx_var.violations = (violations_ptr);                                                                 \
        ctx_var.path_depth = 0;                                                                                \
        ctx_var.failed = false;                                                                                \
        if (!(msg_ptr)) return false

    #define PB_VALIDATE_END(ctx_var, violations_ptr)                                                           \
        (void)(violations_ptr);                                                                                \
        return !(ctx_var).failed

    /* Per-field context helpers. These wrap push/pop of the field name
     * into the validation context's path stack (only kept when there is a
     * violations buffer to report paths to).
     */
    #define PB_VALIDATE_FIELD_BEGIN(ctx_var, field_name_str)                                                   \
        do {                                                                                                   \
            if ((ctx_var).violations && !pb_validate_context_push_field(&(ctx_var), (field_name_str)))         \
                return false;                                                                                  \
        } while (0)

    #define PB_VALIDATE_FIELD_END(ctx_var)                                                                     \
        do {                                                                                                   \
            if ((ctx_var).violations) pb_validate_context_pop_field(&(ctx_var));                               \
        } while (0)

    /* Same for a repeated-item index segment: without a violations buffer
     * there is no path to track, so loops over items make no calls. */
    #define PB_VALIDATE_PUSH_INDEX(ctx_var, index_expr)                                                        \
        do {                                                                                                   \
            if ((ctx_var).violations) (void)pb_validate_context_push_index(&(ctx_var), (index_expr));          \
        } while (0)

    #define PB_VALIDATE_POP_INDEX(ctx_var)                                                                     \
        do {                                                                                                   \
            if ((ctx_var).violations) pb_validate_context_pop_index(&(ctx_var));                               \
        } while (0)

    /* Helper for guarding checks behind has_XXX flag for OPTIONAL fields.
     * The generator expands FIELD_RULES_ENUM to the field.rules symbol when
     * it knows the field is optional, so that checks are skipped when the
     * field is unset.
     */
    #define PB_VALIDATE_IF_OPTIONAL(has_flag_expr, CODE) do {                                                  \
            if (has_flag_expr) {                                                                               \
                CODE                                                                                           \
            }                                                                                                  \
        } while (0)

    /* Whether a failed check should abort validation immediately.
     * Prod (PB_VALIDATE_DEBUG undefined): compile-time constant, folds away
     * entirely -- this is what makes early-exit "free" in the fast path.
     * Debug: always 0, forcing every check to run so all violations on a
     * message are collected in one call.
     */
    #ifdef PB_VALIDATE_DEBUG
    #define PB_VALIDATE_SHOULD_EXIT(ctx_var) (0)
    #else
    #define PB_VALIDATE_SHOULD_EXIT(ctx_var) (PB_VALIDATE_EARLY_EXIT)
    #endif

    /* Record a violation using the context's current path stack and a
     * static (string-literal) message. This is the single point every
     * check macro below funnels through; behavior (whether the message is
     * copied or stored by pointer) is decided once, in pb_violations_add's
     * implementation, based on PB_VALIDATE_DEBUG. It always marks the
     * call as failed, with or without a violations buffer. */
    #define PB_VALIDATE_RECORD(ctx_var, CONSTRAINT_ID, MESSAGE)                                                \
        pb_violations_record_at(&(ctx_var), (CONSTRAINT_ID), (MESSAGE), PB_VALIDATE_WHERE)

    /* Generic numeric comparison helper. The generator supplies the
     * concrete C type, validator function and rule enum.
     */
#ifdef PB_VALIDATE_DEBUG
    #define PB_VALIDATE_NUMERIC_GENERIC(ctx_var, msg_ptr, field_name, CTYPE, FUNC, RULE_ENUM, VALUE_EXPR, CONSTRAINT_ID) \
        do {                                                                                                   \
            CTYPE pbv_expected = (CTYPE)(VALUE_EXPR);                                                          \
            if (!PB_VALIDATE_COMPARE(FUNC, CTYPE, (msg_ptr)->field_name, pbv_expected, RULE_ENUM)) {           \
                pb_violations_record_numeric(&(ctx_var), (CONSTRAINT_ID), pb_validate_rule_text(RULE_ENUM), \
                                              (double)((msg_ptr)->field_name), (double)pbv_expected);          \
                if (PB_VALIDATE_SHOULD_EXIT(ctx_var)) return false;                                            \
            }                                                                                                  \
        } while (0)
#else
    #define PB_VALIDATE_NUMERIC_GENERIC(ctx_var, msg_ptr, field_name, CTYPE, FUNC, RULE_ENUM, VALUE_EXPR, CONSTRAINT_ID) \
        do {                                                                                                   \
            CTYPE pbv_expected = (CTYPE)(VALUE_EXPR);                                                          \
            if (!PB_VALIDATE_COMPARE(FUNC, CTYPE, (msg_ptr)->field_name, pbv_expected, RULE_ENUM)) {           \
                PB_VALIDATE_RECORD(ctx_var, CONSTRAINT_ID, "Value constraint failed");                         \
                if (PB_VALIDATE_SHOULD_EXIT(ctx_var)) return false;                                            \
            }                                                                                                  \
        } while (0)
#endif

    /* String length helpers for normal (non-callback) string fields. */
#ifdef PB_VALIDATE_DEBUG
    #define PB_VALIDATE_STR_MIN_LEN(ctx_var, msg_ptr, field_name, MIN_LEN, CONSTRAINT_ID)                      \
        do {                                                                                                   \
            uint32_t pbv_min_len_v = (uint32_t)(MIN_LEN);                                                      \
            pb_size_t pbv_len_v = (pb_size_t)strlen((msg_ptr)->field_name);                                    \
            if (!pb_validate_string_inline((msg_ptr)->field_name, pbv_len_v,                                   \
                                           &pbv_min_len_v, PB_VALIDATE_RULE_MIN_LEN)) {                        \
                pb_violations_record_numeric(&(ctx_var), (CONSTRAINT_ID), "String length must be >=",          \
                                              (double)pbv_len_v, (double)pbv_min_len_v);                       \
                if (PB_VALIDATE_SHOULD_EXIT(ctx_var)) return false;                                            \
            }                                                                                                  \
        } while (0)
#else
    #define PB_VALIDATE_STR_MIN_LEN(ctx_var, msg_ptr, field_name, MIN_LEN, CONSTRAINT_ID)                      \
        do {                                                                                                   \
            uint32_t pbv_min_len_v = (uint32_t)(MIN_LEN);                                                      \
            if (!pb_validate_string_inline((msg_ptr)->field_name, (pb_size_t)strlen((msg_ptr)->field_name),    \
                                           &pbv_min_len_v, PB_VALIDATE_RULE_MIN_LEN)) {                        \
                PB_VALIDATE_RECORD(ctx_var, CONSTRAINT_ID, "String too short");                                \
                if (PB_VALIDATE_SHOULD_EXIT(ctx_var)) return false;                                            \
            }                                                                                                  \
        } while (0)
#endif

#ifdef PB_VALIDATE_DEBUG
    #define PB_VALIDATE_STR_MAX_LEN(ctx_var, msg_ptr, field_name, MAX_LEN, CONSTRAINT_ID)                      \
        do {                                                                                                   \
            uint32_t pbv_max_len_v = (uint32_t)(MAX_LEN);                                                      \
            pb_size_t pbv_len_v = (pb_size_t)strlen((msg_ptr)->field_name);                                    \
            if (!pb_validate_string_inline((msg_ptr)->field_name, pbv_len_v,                                   \
                                           &pbv_max_len_v, PB_VALIDATE_RULE_MAX_LEN)) {                        \
                pb_violations_record_numeric(&(ctx_var), (CONSTRAINT_ID), "String length must be <=",          \
                                              (double)pbv_len_v, (double)pbv_max_len_v);                       \
                if (PB_VALIDATE_SHOULD_EXIT(ctx_var)) return false;                                            \
            }                                                                                                  \
        } while (0)
#else
    #define PB_VALIDATE_STR_MAX_LEN(ctx_var, msg_ptr, field_name, MAX_LEN, CONSTRAINT_ID)                      \
        do {                                                                                                   \
            uint32_t pbv_max_len_v = (uint32_t)(MAX_LEN);                                                      \
            if (!pb_validate_string_inline((msg_ptr)->field_name, (pb_size_t)strlen((msg_ptr)->field_name),    \
                                           &pbv_max_len_v, PB_VALIDATE_RULE_MAX_LEN)) {                        \
                PB_VALIDATE_RECORD(ctx_var, CONSTRAINT_ID, "String too long");                                 \
                if (PB_VALIDATE_SHOULD_EXIT(ctx_var)) return false;                                            \
            }                                                                                                  \
        } while (0)
#endif

    /* String pattern helpers for normal (non-callback) string fields. */
    #define PB_VALIDATE_STR_PREFIX(ctx_var, msg_ptr, field_name, PREFIX_STR, CONSTRAINT_ID)                    \
        do {                                                                                                   \
            const char *pbv_prefix = (PREFIX_STR);                                                             \
            if (!pb_validate_string_inline((msg_ptr)->field_name, (pb_size_t)strlen((msg_ptr)->field_name),    \
                                           pbv_prefix, PB_VALIDATE_RULE_PREFIX)) {                             \
                PB_VALIDATE_RECORD(ctx_var, CONSTRAINT_ID, "String must start with specified prefix");         \
                if (PB_VALIDATE_SHOULD_EXIT(ctx_var)) return false;                                            \
            }                                                                                                  \
        } while (0)

    #define PB_VALIDATE_STR_SUFFIX(ctx_var, msg_ptr, field_name, SUFFIX_STR, CONSTRAINT_ID)                    \
        do {                                                                                                   \
            const char *pbv_suffix = (SUFFIX_STR);                                                             \
            if (!pb_validate_string_inline((msg_ptr)->field_name, (pb_size_t)strlen((msg_ptr)->field_name),    \
                                           pbv_suffix, PB_VALIDATE_RULE_SUFFIX)) {                             \
                PB_VALIDATE_RECORD(ctx_var, CONSTRAINT_ID, "String must end with specified suffix");           \
                if (PB_VALIDATE_SHOULD_EXIT(ctx_var)) return false;                                            \
            }                                                                                                  \
        } while (0)

    #define PB_VALIDATE_STR_CONTAINS(ctx_var, msg_ptr, field_name, NEEDLE_STR, CONSTRAINT_ID)                  \
        do {                                                                                                   \
            const char *pbv_needle = (NEEDLE_STR);                                                             \
            if (!pb_validate_string_inline((msg_ptr)->field_name, (pb_size_t)strlen((msg_ptr)->field_name),    \
                                           pbv_needle, PB_VALIDATE_RULE_CONTAINS)) {                           \
                PB_VALIDATE_RECORD(ctx_var, CONSTRAINT_ID, "String must contain specified substring");         \
                if (PB_VALIDATE_SHOULD_EXIT(ctx_var)) return false;                                            \
            }                                                                                                  \
        } while (0)

    /* String const_value helper for normal (non-callback) string fields. */
    #define PB_VALIDATE_STR_CONST(ctx_var, msg_ptr, field_name, CONST_STR, CONSTRAINT_ID)                      \
        do {                                                                                                   \
            const char *pbv_const = (CONST_STR);                                                               \
            if (!pb_validate_string_inline((msg_ptr)->field_name, (pb_size_t)strlen((msg_ptr)->field_name),    \
                                           pbv_const, PB_VALIDATE_RULE_EQ)) {                                  \
                PB_VALIDATE_RECORD(ctx_var, CONSTRAINT_ID, "Value must equal specified constant");             \
                if (PB_VALIDATE_SHOULD_EXIT(ctx_var)) return false;                                            \
            }                                                                                                  \
        } while (0)

    /* String format validation helpers for normal (non-callback) string fields.
     * These macros validate email, hostname, IP address, and ASCII format.
     */
    #define PB_VALIDATE_STR_FORMAT(ctx_var, msg_ptr, field_name, RULE_ENUM, CONSTRAINT_ID, ERR_MSG)            \
        do {                                                                                                   \
            if (!pb_validate_string_inline((msg_ptr)->field_name, (pb_size_t)strlen((msg_ptr)->field_name),    \
                                           NULL, (RULE_ENUM))) {                                               \
                PB_VALIDATE_RECORD(ctx_var, CONSTRAINT_ID, ERR_MSG);                                           \
                if (PB_VALIDATE_SHOULD_EXIT(ctx_var)) return false;                                            \
            }                                                                                                  \
        } while (0)

    #define PB_VALIDATE_STR_ASCII(ctx_var, msg_ptr, field_name, CONSTRAINT_ID)                                 \
        PB_VALIDATE_STR_FORMAT(ctx_var, msg_ptr, field_name, PB_VALIDATE_RULE_ASCII, CONSTRAINT_ID, "String must contain only ASCII characters")

    #define PB_VALIDATE_STR_EMAIL(ctx_var, msg_ptr, field_name, CONSTRAINT_ID)                                 \
        PB_VALIDATE_STR_FORMAT(ctx_var, msg_ptr, field_name, PB_VALIDATE_RULE_EMAIL, CONSTRAINT_ID, "String format validation failed")

    #define PB_VALIDATE_STR_HOSTNAME(ctx_var, msg_ptr, field_name, CONSTRAINT_ID)                              \
        PB_VALIDATE_STR_FORMAT(ctx_var, msg_ptr, field_name, PB_VALIDATE_RULE_HOSTNAME, CONSTRAINT_ID, "String format validation failed")

    #define PB_VALIDATE_STR_IP(ctx_var, msg_ptr, field_name, CONSTRAINT_ID)                                    \
        PB_VALIDATE_STR_FORMAT(ctx_var, msg_ptr, field_name, PB_VALIDATE_RULE_IP, CONSTRAINT_ID, "String format validation failed")

    #define PB_VALIDATE_STR_IPV4(ctx_var, msg_ptr, field_name, CONSTRAINT_ID)                                  \
        PB_VALIDATE_STR_FORMAT(ctx_var, msg_ptr, field_name, PB_VALIDATE_RULE_IPV4, CONSTRAINT_ID, "String format validation failed")

    #define PB_VALIDATE_STR_IPV6(ctx_var, msg_ptr, field_name, CONSTRAINT_ID)                                  \
        PB_VALIDATE_STR_FORMAT(ctx_var, msg_ptr, field_name, PB_VALIDATE_RULE_IPV6, CONSTRAINT_ID, "String format validation failed")

    /* Generic string validation macro for format rules (email, hostname, ip, etc.)
     * that don't require a parameter value. For callback-based string fields.
     */
    #define PB_VALIDATE_STRING_CALLBACK_FORMAT(ctx_var, msg_ptr, field_name, RULE_ENUM, CONSTRAINT_ID, ERR_MSG) \
        do {                                                                                                   \
            const char *pbv_s = NULL; pb_size_t pbv_l = 0;                                                     \
            if (pb_read_callback_string(&(msg_ptr)->field_name, &pbv_s, &pbv_l)) {                             \
                if (!pb_validate_string_inline(pbv_s, pbv_l, NULL, (RULE_ENUM))) {                             \
                    PB_VALIDATE_RECORD(ctx_var, CONSTRAINT_ID, ERR_MSG);                                       \
                    if (PB_VALIDATE_SHOULD_EXIT(ctx_var)) return false;                                        \
                }                                                                                              \
            }                                                                                                  \
        } while (0)

    /* Generic string validation macro for length rules (min_len, max_len).
     * For callback-based string fields.
     */
    #define PB_VALIDATE_STRING_CALLBACK_LEN(ctx_var, msg_ptr, field_name, RULE_ENUM, LEN_VALUE, CONSTRAINT_ID, ERR_MSG) \
        do {                                                                                                   \
            const char *pbv_s = NULL; pb_size_t pbv_l = 0;                                                     \
            if (pb_read_callback_string(&(msg_ptr)->field_name, &pbv_s, &pbv_l)) {                             \
                uint32_t pbv_len_v = (uint32_t)(LEN_VALUE);                                                    \
                if (!pb_validate_string_inline(pbv_s, pbv_l, &pbv_len_v, (RULE_ENUM))) {                       \
                    PB_VALIDATE_RECORD(ctx_var, CONSTRAINT_ID, ERR_MSG);                                       \
                    if (PB_VALIDATE_SHOULD_EXIT(ctx_var)) return false;                                        \
                }                                                                                              \
            }                                                                                                  \
        } while (0)

    /* Generic string validation macro for pattern rules (prefix, suffix, contains).
     * For callback-based string fields.
     */
    #define PB_VALIDATE_STRING_CALLBACK_PATTERN(ctx_var, msg_ptr, field_name, RULE_ENUM, PATTERN_STR, CONSTRAINT_ID, ERR_MSG) \
        do {                                                                                                   \
            const char *pbv_s = NULL; pb_size_t pbv_l = 0;                                                     \
            if (pb_read_callback_string(&(msg_ptr)->field_name, &pbv_s, &pbv_l)) {                             \
                const char *pbv_pattern = (PATTERN_STR);                                                       \
                if (!pb_validate_string_inline(pbv_s, pbv_l, pbv_pattern, (RULE_ENUM))) {                      \
                    PB_VALIDATE_RECORD(ctx_var, CONSTRAINT_ID, ERR_MSG);                                       \
                    if (PB_VALIDATE_SHOULD_EXIT(ctx_var)) return false;                                        \
                }                                                                                              \
            }                                                                                                  \
        } while (0)

    /* Unified generic string macro for any rule type with optional parameter.
     * RULE_DATA_EXPR should be a pointer to rule data or NULL for format rules.
     * For callback-based string fields.
     */
    #define PB_VALIDATE_STRING_GENERIC(ctx_var, msg_ptr, field_name, RULE_ENUM, RULE_DATA_EXPR, CONSTRAINT_ID, ERR_MSG) \
        do {                                                                                                   \
            const char *pbv_s = NULL; pb_size_t pbv_l = 0;                                                     \
            if (pb_read_callback_string(&(msg_ptr)->field_name, &pbv_s, &pbv_l)) {                             \
                if (!pb_validate_string_inline(pbv_s, pbv_l, (RULE_DATA_EXPR), (RULE_ENUM))) {                 \
                    PB_VALIDATE_RECORD(ctx_var, CONSTRAINT_ID, ERR_MSG);                                       \
                    if (PB_VALIDATE_SHOULD_EXIT(ctx_var)) return false;                                        \
                }                                                                                              \
            }                                                                                                  \
        } while (0)

    /* Format validation macros for callback-based string fields */
    #define PB_VALIDATE_STRING_EMAIL(ctx_var, msg_ptr, field_name, CONSTRAINT_ID)                              \
        PB_VALIDATE_STRING_CALLBACK_FORMAT(ctx_var, msg_ptr, field_name, PB_VALIDATE_RULE_EMAIL, CONSTRAINT_ID, "String format validation failed")

    #define PB_VALIDATE_STRING_HOSTNAME(ctx_var, msg_ptr, field_name, CONSTRAINT_ID)                           \
        PB_VALIDATE_STRING_CALLBACK_FORMAT(ctx_var, msg_ptr, field_name, PB_VALIDATE_RULE_HOSTNAME, CONSTRAINT_ID, "String format validation failed")

    #define PB_VALIDATE_STRING_IP(ctx_var, msg_ptr, field_name, CONSTRAINT_ID)                                 \
        PB_VALIDATE_STRING_CALLBACK_FORMAT(ctx_var, msg_ptr, field_name, PB_VALIDATE_RULE_IP, CONSTRAINT_ID, "String format validation failed")

    #define PB_VALIDATE_STRING_IPV4(ctx_var, msg_ptr, field_name, CONSTRAINT_ID)                               \
        PB_VALIDATE_STRING_CALLBACK_FORMAT(ctx_var, msg_ptr, field_name, PB_VALIDATE_RULE_IPV4, CONSTRAINT_ID, "String format validation failed")

    #define PB_VALIDATE_STRING_IPV6(ctx_var, msg_ptr, field_name, CONSTRAINT_ID)                               \
        PB_VALIDATE_STRING_CALLBACK_FORMAT(ctx_var, msg_ptr, field_name, PB_VALIDATE_RULE_IPV6, CONSTRAINT_ID, "String format validation failed")

    #define PB_VALIDATE_STRING_ASCII(ctx_var, msg_ptr, field_name, CONSTRAINT_ID)                              \
        PB_VALIDATE_STRING_CALLBACK_FORMAT(ctx_var, msg_ptr, field_name, PB_VALIDATE_RULE_ASCII, CONSTRAINT_ID, "String must contain only ASCII characters")

    /* Length validation macros for callback-based string fields */
    #define PB_VALIDATE_STRING_MIN_LEN(ctx_var, msg_ptr, field_name, MIN_LEN, CONSTRAINT_ID)                   \
        PB_VALIDATE_STRING_CALLBACK_LEN(ctx_var, msg_ptr, field_name, PB_VALIDATE_RULE_MIN_LEN, MIN_LEN, CONSTRAINT_ID, "String too short")

    #define PB_VALIDATE_STRING_MAX_LEN(ctx_var, msg_ptr, field_name, MAX_LEN, CONSTRAINT_ID)                   \
        PB_VALIDATE_STRING_CALLBACK_LEN(ctx_var, msg_ptr, field_name, PB_VALIDATE_RULE_MAX_LEN, MAX_LEN, CONSTRAINT_ID, "String too long")

    /* Pattern validation macros for callback-based string fields */
    #define PB_VALIDATE_STRING_PREFIX(ctx_var, msg_ptr, field_name, PREFIX_STR, CONSTRAINT_ID)                 \
        PB_VALIDATE_STRING_CALLBACK_PATTERN(ctx_var, msg_ptr, field_name, PB_VALIDATE_RULE_PREFIX, PREFIX_STR, CONSTRAINT_ID, "String must start with specified prefix")

    #define PB_VALIDATE_STRING_SUFFIX(ctx_var, msg_ptr, field_name, SUFFIX_STR, CONSTRAINT_ID)                 \
        PB_VALIDATE_STRING_CALLBACK_PATTERN(ctx_var, msg_ptr, field_name, PB_VALIDATE_RULE_SUFFIX, SUFFIX_STR, CONSTRAINT_ID, "String must end with specified suffix")

    #define PB_VALIDATE_STRING_CONTAINS(ctx_var, msg_ptr, field_name, NEEDLE_STR, CONSTRAINT_ID)               \
        PB_VALIDATE_STRING_CALLBACK_PATTERN(ctx_var, msg_ptr, field_name, PB_VALIDATE_RULE_CONTAINS, NEEDLE_STR, CONSTRAINT_ID, "String must contain specified substring")

    /* Repeated field size helpers working on *_count naming convention. */
    #define PB_VALIDATE_MIN_ITEMS(ctx_var, msg_ptr, field_name, MIN_ITEMS, CONSTRAINT_ID)                      \
        do {                                                                                                   \
            if (!pb_validate_min_items((msg_ptr)->field_name##_count, (MIN_ITEMS))) {                          \
                PB_VALIDATE_RECORD(ctx_var, CONSTRAINT_ID, "Too few items");                                   \
                if (PB_VALIDATE_SHOULD_EXIT(ctx_var)) return false;                                            \
            }                                                                                                  \
        } while (0)

    #define PB_VALIDATE_MAX_ITEMS(ctx_var, msg_ptr, field_name, MAX_ITEMS, CONSTRAINT_ID)                      \
        do {                                                                                                   \
            if (!pb_validate_max_items((msg_ptr)->field_name##_count, (MAX_ITEMS))) {                          \
                PB_VALIDATE_RECORD(ctx_var, CONSTRAINT_ID, "Too many items");                                  \
                if (PB_VALIDATE_SHOULD_EXIT(ctx_var)) return false;                                            \
            }                                                                                                  \
        } while (0)

    /* Repeated unique validation for scalar types (direct comparison). */
    #define PB_VALIDATE_REPEATED_UNIQUE_SCALAR(ctx_var, msg_ptr, field_name, CONSTRAINT_ID)                    \
        do {                                                                                                   \
            pb_size_t pbv_i;                                                                                   \
            for (pbv_i = 0; pbv_i < (msg_ptr)->field_name##_count; ++pbv_i) {                                  \
                pb_size_t pbv_j;                                                                               \
                for (pbv_j = pbv_i + 1; pbv_j < (msg_ptr)->field_name##_count; ++pbv_j) {                      \
                    if ((msg_ptr)->field_name[pbv_i] == (msg_ptr)->field_name[pbv_j]) {                        \
                        PB_VALIDATE_RECORD(ctx_var, CONSTRAINT_ID, "Repeated field elements must be unique");  \
                        if (PB_VALIDATE_SHOULD_EXIT(ctx_var)) return false;                                    \
                    }                                                                                          \
                }                                                                                              \
            }                                                                                                  \
        } while (0)

    /* Repeated unique validation for string types (strcmp comparison). */
    #define PB_VALIDATE_REPEATED_UNIQUE_STRING(ctx_var, msg_ptr, field_name, CONSTRAINT_ID)                    \
        do {                                                                                                   \
            pb_size_t pbv_i;                                                                                   \
            for (pbv_i = 0; pbv_i < (msg_ptr)->field_name##_count; ++pbv_i) {                                  \
                pb_size_t pbv_j;                                                                               \
                for (pbv_j = pbv_i + 1; pbv_j < (msg_ptr)->field_name##_count; ++pbv_j) {                      \
                    if (strcmp((msg_ptr)->field_name[pbv_i], (msg_ptr)->field_name[pbv_j]) == 0) {             \
                        PB_VALIDATE_RECORD(ctx_var, CONSTRAINT_ID, "Repeated field elements must be unique");  \
                        if (PB_VALIDATE_SHOULD_EXIT(ctx_var)) return false;                                    \
                    }                                                                                          \
                }                                                                                              \
            }                                                                                                  \
        } while (0)

    /* Repeated unique validation for bytes types (memcmp comparison). */
    #define PB_VALIDATE_REPEATED_UNIQUE_BYTES(ctx_var, msg_ptr, field_name, CONSTRAINT_ID)                     \
        do {                                                                                                   \
            pb_size_t pbv_i;                                                                                   \
            for (pbv_i = 0; pbv_i < (msg_ptr)->field_name##_count; ++pbv_i) {                                  \
                pb_size_t pbv_j;                                                                               \
                for (pbv_j = pbv_i + 1; pbv_j < (msg_ptr)->field_name##_count; ++pbv_j) {                      \
                    if ((msg_ptr)->field_name[pbv_i].size == (msg_ptr)->field_name[pbv_j].size &&              \
                        memcmp((msg_ptr)->field_name[pbv_i].bytes, (msg_ptr)->field_name[pbv_j].bytes,         \
                               (msg_ptr)->field_name[pbv_i].size) == 0) {                                      \
                        PB_VALIDATE_RECORD(ctx_var, CONSTRAINT_ID, "Repeated field elements must be unique");  \
                        if (PB_VALIDATE_SHOULD_EXIT(ctx_var)) return false;                                    \
                    }                                                                                          \
                }                                                                                              \
            }                                                                                                  \
        } while (0)

    /* Repeated items string length validation macros. */
    #define PB_VALIDATE_REPEATED_ITEMS_STR_MIN_LEN(ctx_var, msg_ptr, field_name, MIN_LEN, CONSTRAINT_ID)       \
        do {                                                                                                   \
            pb_size_t pbv_i;                                                                                   \
            for (pbv_i = 0; pbv_i < (msg_ptr)->field_name##_count; ++pbv_i) {                                  \
                uint32_t pbv_min_len_v = (uint32_t)(MIN_LEN);                                                  \
                PB_VALIDATE_PUSH_INDEX(ctx_var, pbv_i);                                                        \
                if (!pb_validate_string_inline((msg_ptr)->field_name[pbv_i],                                   \
                                               (pb_size_t)strlen((msg_ptr)->field_name[pbv_i]),                \
                                               &pbv_min_len_v, PB_VALIDATE_RULE_MIN_LEN)) {                    \
                    PB_VALIDATE_RECORD(ctx_var, CONSTRAINT_ID, "String too short");                            \
                    if (PB_VALIDATE_SHOULD_EXIT(ctx_var)) { PB_VALIDATE_POP_INDEX(ctx_var); return false; }    \
                }                                                                                              \
                PB_VALIDATE_POP_INDEX(ctx_var);                                                                \
            }                                                                                                  \
        } while (0)

    #define PB_VALIDATE_REPEATED_ITEMS_STR_MAX_LEN(ctx_var, msg_ptr, field_name, MAX_LEN, CONSTRAINT_ID)       \
        do {                                                                                                   \
            pb_size_t pbv_i;                                                                                   \
            for (pbv_i = 0; pbv_i < (msg_ptr)->field_name##_count; ++pbv_i) {                                  \
                uint32_t pbv_max_len_v = (uint32_t)(MAX_LEN);                                                  \
                PB_VALIDATE_PUSH_INDEX(ctx_var, pbv_i);                                                        \
                if (!pb_validate_string_inline((msg_ptr)->field_name[pbv_i],                                   \
                                               (pb_size_t)strlen((msg_ptr)->field_name[pbv_i]),                \
                                               &pbv_max_len_v, PB_VALIDATE_RULE_MAX_LEN)) {                    \
                    PB_VALIDATE_RECORD(ctx_var, CONSTRAINT_ID, "String too long");                             \
                    if (PB_VALIDATE_SHOULD_EXIT(ctx_var)) { PB_VALIDATE_POP_INDEX(ctx_var); return false; }    \
                }                                                                                              \
                PB_VALIDATE_POP_INDEX(ctx_var);                                                                \
            }                                                                                                  \
        } while (0)

    /* Repeated items numeric validation macro. */
    #define PB_VALIDATE_REPEATED_ITEMS_NUMERIC(ctx_var, msg_ptr, field_name, CTYPE, FUNC, RULE_ENUM, VALUE_EXPR, CONSTRAINT_ID) \
        do {                                                                                                   \
            pb_size_t pbv_i;                                                                                   \
            for (pbv_i = 0; pbv_i < (msg_ptr)->field_name##_count; ++pbv_i) {                                  \
                CTYPE pbv_expected = (CTYPE)(VALUE_EXPR);                                                      \
                PB_VALIDATE_PUSH_INDEX(ctx_var, pbv_i);                                                        \
                if (!PB_VALIDATE_COMPARE(FUNC, CTYPE, (msg_ptr)->field_name[pbv_i], pbv_expected, RULE_ENUM)) { \
                    PB_VALIDATE_RECORD(ctx_var, CONSTRAINT_ID, "Value constraint failed");                     \
                    if (PB_VALIDATE_SHOULD_EXIT(ctx_var)) { PB_VALIDATE_POP_INDEX(ctx_var); return false; }    \
                }                                                                                              \
                PB_VALIDATE_POP_INDEX(ctx_var);                                                                \
            }                                                                                                  \
        } while (0)

    /* Bytes length validation macros. */
    #define PB_VALIDATE_BYTES_MIN_LEN(ctx_var, msg_ptr, field_name, MIN_LEN, CONSTRAINT_ID)                    \
        do {                                                                                                   \
            if ((msg_ptr)->field_name.size < (MIN_LEN)) {                                                      \
                PB_VALIDATE_RECORD(ctx_var, CONSTRAINT_ID, "Bytes too short");                                 \
                if (PB_VALIDATE_SHOULD_EXIT(ctx_var)) return false;                                            \
            }                                                                                                  \
        } while (0)

    #define PB_VALIDATE_BYTES_MAX_LEN(ctx_var, msg_ptr, field_name, MAX_LEN, CONSTRAINT_ID)                    \
        do {                                                                                                   \
            if ((msg_ptr)->field_name.size > (MAX_LEN)) {                                                      \
                PB_VALIDATE_RECORD(ctx_var, CONSTRAINT_ID, "Bytes too long");                                  \
                if (PB_VALIDATE_SHOULD_EXIT(ctx_var)) return false;                                            \
            }                                                                                                  \
        } while (0)

    /* Bytes const_value validation macro. The expected value is given as a
     * plain byte array plus its length, so that the generated code does not
     * need to construct a pb_bytes_array_t literal.
     */
    #define PB_VALIDATE_BYTES_CONST(ctx_var, msg_ptr, field_name, EXPECTED_ARR, EXPECTED_SIZE, CONSTRAINT_ID)  \
        do {                                                                                                   \
            if ((msg_ptr)->field_name.size != (pb_size_t)(EXPECTED_SIZE) ||                                    \
                ((EXPECTED_SIZE) > 0 &&                                                                        \
                 memcmp((msg_ptr)->field_name.bytes, (EXPECTED_ARR), (size_t)(EXPECTED_SIZE)) != 0)) {         \
                PB_VALIDATE_RECORD(ctx_var, CONSTRAINT_ID, "Value must equal specified constant");             \
                if (PB_VALIDATE_SHOULD_EXIT(ctx_var)) return false;                                            \
            }                                                                                                  \
        } while (0)

    /* Enum defined_only validation macro.
     * values_arr must be an array of valid enum values.
     */
    #define PB_VALIDATE_ENUM_DEFINED_ONLY(ctx_var, msg_ptr, field_name, values_arr, CONSTRAINT_ID)             \
        do {                                                                                                   \
            if (!pb_validate_enum_defined_only((int)(msg_ptr)->field_name, (values_arr),                       \
                    (pb_size_t)(sizeof(values_arr)/sizeof((values_arr)[0])))) {                                \
                PB_VALIDATE_RECORD(ctx_var, CONSTRAINT_ID, "Value must be a defined enum value");              \
                if (PB_VALIDATE_SHOULD_EXIT(ctx_var)) return false;                                            \
            }                                                                                                  \
        } while (0)

    /* Nested message validation macros. */
    #define PB_VALIDATE_NESTED_MSG(ctx_var, validate_func, msg_ptr, field_name, violations_ptr)                \
        do {                                                                                                   \
            pb_size_t pbv_first = pb_violations_count((ctx_var).violations);                            \
            bool pbv_ok_nested = validate_func(&(msg_ptr)->field_name, (violations_ptr));               \
            if (!pbv_ok_nested) pb_validate_context_prefix(&(ctx_var), pbv_first);                      \
            if (!pbv_ok_nested) (ctx_var).failed = true;                                                       \
            if (!pbv_ok_nested && PB_VALIDATE_SHOULD_EXIT(ctx_var)) {                                          \
                pb_validate_context_pop_field(&(ctx_var));                                                     \
                return false;                                                                                  \
            }                                                                                                  \
        } while (0)

    #define PB_VALIDATE_NESTED_MSG_OPTIONAL(ctx_var, validate_func, msg_ptr, field_name, violations_ptr)       \
        do {                                                                                                   \
            if ((msg_ptr)->has_##field_name) {                                                                 \
                pb_size_t pbv_first = pb_violations_count((ctx_var).violations);                        \
                bool pbv_ok_nested = validate_func(&(msg_ptr)->field_name, (violations_ptr));           \
                if (!pbv_ok_nested) pb_validate_context_prefix(&(ctx_var), pbv_first);                  \
                if (!pbv_ok_nested) (ctx_var).failed = true;                                                   \
            if (!pbv_ok_nested && PB_VALIDATE_SHOULD_EXIT(ctx_var)) {                                          \
                    pb_validate_context_pop_field(&(ctx_var));                                                 \
                    return false;                                                                              \
                }                                                                                              \
            }                                                                                                  \
        } while (0)

    /* Sub-messages in an array: every entry is validated and reported by index.
     * ITEM is the sub-message of entry pbv_i, e.g. (msg)->items[pbv_i];
     * COUNT is the number of valid entries.
     */
    #define PB_VALIDATE_NESTED_MSG_ITEMS(ctx_var, validate_func, ITEM, COUNT, violations_ptr)                  \
        do {                                                                                                   \
            pb_size_t pbv_n = (pb_size_t)(COUNT);                                                              \
            pb_size_t pbv_i;                                                                                   \
            for (pbv_i = 0; pbv_i < pbv_n; ++pbv_i) {                                                          \
                bool pbv_ok_nested;                                                                     \
                pb_size_t pbv_first;                                                                    \
                PB_VALIDATE_PUSH_INDEX(ctx_var, pbv_i);                                                        \
                pbv_first = pb_violations_count((ctx_var).violations);                                  \
                pbv_ok_nested = validate_func(&(ITEM), (violations_ptr));                               \
                if (!pbv_ok_nested) pb_validate_context_prefix(&(ctx_var), pbv_first);                  \
                PB_VALIDATE_POP_INDEX(ctx_var);                                                                \
                if (!pbv_ok_nested) (ctx_var).failed = true;                                                   \
                if (!pbv_ok_nested && PB_VALIDATE_SHOULD_EXIT(ctx_var)) {                                      \
                    pb_validate_context_pop_field(&(ctx_var));                                                 \
                    return false;                                                                              \
                }                                                                                              \
            }                                                                                                  \
        } while (0)

    /* Repeated sub-messages (field_name_count entries). */
    #define PB_VALIDATE_NESTED_MSG_REPEATED(ctx_var, validate_func, msg_ptr, field_name, violations_ptr)       \
        PB_VALIDATE_NESTED_MSG_ITEMS(ctx_var, validate_func, (msg_ptr)->field_name[pbv_i],                     \
                                     (msg_ptr)->field_name##_count, violations_ptr)

    /* Same for fixed_count arrays, which have no _count member. */
    #define PB_VALIDATE_NESTED_MSG_FIXARRAY(ctx_var, validate_func, msg_ptr, field_name, violations_ptr)       \
        PB_VALIDATE_NESTED_MSG_ITEMS(ctx_var, validate_func, (msg_ptr)->field_name[pbv_i],                     \
                                     sizeof((msg_ptr)->field_name) / sizeof((msg_ptr)->field_name[0]),         \
                                     violations_ptr)

    /* map<K, V> with a message V: validates the value of every entry. */
    #define PB_VALIDATE_NESTED_MAP_VALUES(ctx_var, validate_func, msg_ptr, field_name, violations_ptr)         \
        PB_VALIDATE_NESTED_MSG_ITEMS(ctx_var, validate_func, (msg_ptr)->field_name[pbv_i].value,               \
                                     (msg_ptr)->field_name##_count, violations_ptr)

    /* Older form, kept for code generated before PB_VALIDATE_NESTED_MSG_ITEMS:
     * MEMBER is ".value" for map values; for plain arrays use the macros above
     * rather than an empty MEMBER argument.
     */
    #define PB_VALIDATE_NESTED_MSG_ARRAY(ctx_var, validate_func, msg_ptr, field_name, COUNT, MEMBER, violations_ptr) \
        PB_VALIDATE_NESTED_MSG_ITEMS(ctx_var, validate_func, (msg_ptr)->field_name[pbv_i] MEMBER, COUNT, violations_ptr)

    /* Message held in a oneof arm: validated only while that arm is selected
     * (the caller is already inside the matching case).
     */
    #define PB_VALIDATE_NESTED_MSG_ONEOF(ctx_var, validate_func, msg_ptr, oneof_name, field_name, violations_ptr) \
        do {                                                                                                   \
            pb_size_t pbv_first = pb_violations_count((ctx_var).violations);                            \
            bool pbv_ok_nested = validate_func(&(msg_ptr)->oneof_name.field_name, (violations_ptr));    \
            if (!pbv_ok_nested) pb_validate_context_prefix(&(ctx_var), pbv_first);                      \
            if (!pbv_ok_nested) (ctx_var).failed = true;                                                       \
            if (!pbv_ok_nested && PB_VALIDATE_SHOULD_EXIT(ctx_var)) {                                          \
                pb_validate_context_pop_field(&(ctx_var));                                                     \
                return false;                                                                                  \
            }                                                                                                  \
        } while (0)

    #define PB_VALIDATE_NESTED_MSG_POINTER(ctx_var, validate_func, msg_ptr, field_name, violations_ptr)        \
        do {                                                                                                   \
            if ((msg_ptr)->field_name) {                                                                       \
                pb_size_t pbv_first = pb_violations_count((ctx_var).violations);                        \
                bool pbv_ok_nested = validate_func((msg_ptr)->field_name, (violations_ptr));            \
                if (!pbv_ok_nested) pb_validate_context_prefix(&(ctx_var), pbv_first);                  \
                if (!pbv_ok_nested) (ctx_var).failed = true;                                                   \
            if (!pbv_ok_nested && PB_VALIDATE_SHOULD_EXIT(ctx_var)) {                                          \
                    pb_validate_context_pop_field(&(ctx_var));                                                 \
                    return false;                                                                              \
                }                                                                                              \
            }                                                                                                  \
        } while (0)

    /* Oneof member validation macros.
     * These operate on oneof member fields accessed via msg->oneof_name.field_name
     */
    #define PB_VALIDATE_ONEOF_NUMERIC(ctx_var, msg_ptr, oneof_name, field_name, CTYPE, FUNC, RULE_ENUM, VALUE_EXPR, CONSTRAINT_ID) \
        do {                                                                                                   \
            CTYPE pbv_expected = (CTYPE)(VALUE_EXPR);                                                          \
            if (!PB_VALIDATE_COMPARE(FUNC, CTYPE, (msg_ptr)->oneof_name.field_name, pbv_expected, RULE_ENUM)) { \
                PB_VALIDATE_RECORD(ctx_var, CONSTRAINT_ID, "Value constraint failed");                         \
                if (PB_VALIDATE_SHOULD_EXIT(ctx_var)) return false;                                            \
            }                                                                                                  \
        } while (0)

    #define PB_VALIDATE_ONEOF_STR_MIN_LEN(ctx_var, msg_ptr, oneof_name, field_name, MIN_LEN, CONSTRAINT_ID)    \
        do {                                                                                                   \
            uint32_t pbv_min_len = (MIN_LEN);                                                                  \
            if (!pb_validate_string_inline((msg_ptr)->oneof_name.field_name,                                   \
                    (pb_size_t)strlen((msg_ptr)->oneof_name.field_name),                                       \
                    &pbv_min_len, PB_VALIDATE_RULE_MIN_LEN)) {                                                 \
                PB_VALIDATE_RECORD(ctx_var, CONSTRAINT_ID, "String too short");                                \
                if (PB_VALIDATE_SHOULD_EXIT(ctx_var)) return false;                                            \
            }                                                                                                  \
        } while (0)

    #define PB_VALIDATE_ONEOF_STR_MAX_LEN(ctx_var, msg_ptr, oneof_name, field_name, MAX_LEN, CONSTRAINT_ID)    \
        do {                                                                                                   \
            uint32_t pbv_max_len = (MAX_LEN);                                                                  \
            if (!pb_validate_string_inline((msg_ptr)->oneof_name.field_name,                                   \
                    (pb_size_t)strlen((msg_ptr)->oneof_name.field_name),                                       \
                    &pbv_max_len, PB_VALIDATE_RULE_MAX_LEN)) {                                                 \
                PB_VALIDATE_RECORD(ctx_var, CONSTRAINT_ID, "String too long");                                 \
                if (PB_VALIDATE_SHOULD_EXIT(ctx_var)) return false;                                            \
            }                                                                                                  \
        } while (0)

    #define PB_VALIDATE_ONEOF_STR_PREFIX(ctx_var, msg_ptr, oneof_name, field_name, PREFIX_STR, CONSTRAINT_ID)  \
        do {                                                                                                   \
            const char *pbv_prefix = (PREFIX_STR);                                                             \
            if (!pb_validate_string_inline((msg_ptr)->oneof_name.field_name,                                   \
                    (pb_size_t)strlen((msg_ptr)->oneof_name.field_name),                                       \
                    pbv_prefix, PB_VALIDATE_RULE_PREFIX)) {                                                    \
                PB_VALIDATE_RECORD(ctx_var, CONSTRAINT_ID, "String must start with specified prefix");         \
                if (PB_VALIDATE_SHOULD_EXIT(ctx_var)) return false;                                            \
            }                                                                                                  \
        } while (0)

    #define PB_VALIDATE_ONEOF_STR_SUFFIX(ctx_var, msg_ptr, oneof_name, field_name, SUFFIX_STR, CONSTRAINT_ID)  \
        do {                                                                                                   \
            const char *pbv_suffix = (SUFFIX_STR);                                                             \
            if (!pb_validate_string_inline((msg_ptr)->oneof_name.field_name,                                   \
                    (pb_size_t)strlen((msg_ptr)->oneof_name.field_name),                                       \
                    pbv_suffix, PB_VALIDATE_RULE_SUFFIX)) {                                                    \
                PB_VALIDATE_RECORD(ctx_var, CONSTRAINT_ID, "String must end with specified suffix");           \
                if (PB_VALIDATE_SHOULD_EXIT(ctx_var)) return false;                                            \
            }                                                                                                  \
        } while (0)

    #define PB_VALIDATE_ONEOF_STR_CONTAINS(ctx_var, msg_ptr, oneof_name, field_name, NEEDLE_STR, CONSTRAINT_ID) \
        do {                                                                                                   \
            const char *pbv_needle = (NEEDLE_STR);                                                             \
            if (!pb_validate_string_inline((msg_ptr)->oneof_name.field_name,                                   \
                    (pb_size_t)strlen((msg_ptr)->oneof_name.field_name),                                       \
                    pbv_needle, PB_VALIDATE_RULE_CONTAINS)) {                                                  \
                PB_VALIDATE_RECORD(ctx_var, CONSTRAINT_ID, "String must contain specified substring");         \
                if (PB_VALIDATE_SHOULD_EXIT(ctx_var)) return false;                                            \
            }                                                                                                  \
        } while (0)

    #define PB_VALIDATE_ONEOF_STR_FORMAT(ctx_var, msg_ptr, oneof_name, field_name, RULE_ENUM, CONSTRAINT_ID, ERR_MSG) \
        do {                                                                                                   \
            if (!pb_validate_string_inline((msg_ptr)->oneof_name.field_name,                                   \
                    (pb_size_t)strlen((msg_ptr)->oneof_name.field_name),                                       \
                    NULL, (RULE_ENUM))) {                                                                      \
                PB_VALIDATE_RECORD(ctx_var, CONSTRAINT_ID, ERR_MSG);                                           \
                if (PB_VALIDATE_SHOULD_EXIT(ctx_var)) return false;                                            \
            }                                                                                                  \
        } while (0)

    #define PB_VALIDATE_ONEOF_BYTES_MIN_LEN(ctx_var, msg_ptr, oneof_name, field_name, MIN_LEN, CONSTRAINT_ID)  \
        do {                                                                                                   \
            if ((msg_ptr)->oneof_name.field_name.size < (MIN_LEN)) {                                           \
                PB_VALIDATE_RECORD(ctx_var, CONSTRAINT_ID, "Bytes too short");                                 \
                if (PB_VALIDATE_SHOULD_EXIT(ctx_var)) return false;                                            \
            }                                                                                                  \
        } while (0)

    #define PB_VALIDATE_ONEOF_BYTES_MAX_LEN(ctx_var, msg_ptr, oneof_name, field_name, MAX_LEN, CONSTRAINT_ID)  \
        do {                                                                                                   \
            if ((msg_ptr)->oneof_name.field_name.size > (MAX_LEN)) {                                           \
                PB_VALIDATE_RECORD(ctx_var, CONSTRAINT_ID, "Bytes too long");                                  \
                if (PB_VALIDATE_SHOULD_EXIT(ctx_var)) return false;                                            \
            }                                                                                                  \
        } while (0)

    #define PB_VALIDATE_ONEOF_STR_CONST(ctx_var, msg_ptr, oneof_name, field_name, CONST_STR, CONSTRAINT_ID)    \
        do {                                                                                                   \
            const char *pbv_const = (CONST_STR);                                                               \
            if (!pb_validate_string_inline((msg_ptr)->oneof_name.field_name,                                   \
                    (pb_size_t)strlen((msg_ptr)->oneof_name.field_name),                                       \
                    pbv_const, PB_VALIDATE_RULE_EQ)) {                                                         \
                PB_VALIDATE_RECORD(ctx_var, CONSTRAINT_ID, "Value must equal specified constant");             \
                if (PB_VALIDATE_SHOULD_EXIT(ctx_var)) return false;                                            \
            }                                                                                                  \
        } while (0)

    #define PB_VALIDATE_ONEOF_BYTES_CONST(ctx_var, msg_ptr, oneof_name, field_name, EXPECTED_ARR, EXPECTED_SIZE, CONSTRAINT_ID) \
        do {                                                                                                   \
            if ((msg_ptr)->oneof_name.field_name.size != (pb_size_t)(EXPECTED_SIZE) ||                         \
                ((EXPECTED_SIZE) > 0 &&                                                                        \
                 memcmp((msg_ptr)->oneof_name.field_name.bytes, (EXPECTED_ARR),                                \
                        (size_t)(EXPECTED_SIZE)) != 0)) {                                                      \
                PB_VALIDATE_RECORD(ctx_var, CONSTRAINT_ID, "Value must equal specified constant");             \
                if (PB_VALIDATE_SHOULD_EXIT(ctx_var)) return false;                                            \
            }                                                                                                  \
        } while (0)

    /* Any field validation macros - these check type_url against allowed/disallowed lists.
     * Note: type_urls is an array of const char*, count is the number of entries.
     */
    #define PB_VALIDATE_ANY_IN(ctx_var, msg_ptr, field_name, type_urls, count, CONSTRAINT_ID)                  \
        do {                                                                                                   \
            if ((msg_ptr)->has_##field_name) {                                                                 \
                const char *pbv_type_url = (const char *)(msg_ptr)->field_name.type_url;                       \
                bool pbv_valid = false;                                                                        \
                size_t pbv_i;                                                                                  \
                for (pbv_i = 0; pbv_i < (count); ++pbv_i) {                                                    \
                    if (pbv_type_url && strcmp(pbv_type_url, (type_urls)[pbv_i]) == 0) {                       \
                        pbv_valid = true;                                                                      \
                        break;                                                                                 \
                    }                                                                                          \
                }                                                                                              \
                if (!pbv_valid) {                                                                              \
                    PB_VALIDATE_RECORD(ctx_var, CONSTRAINT_ID, "type_url not in allowed list");                \
                    if (PB_VALIDATE_SHOULD_EXIT(ctx_var)) return false;                                        \
                }                                                                                              \
            }                                                                                                  \
        } while (0)

    #define PB_VALIDATE_ANY_NOT_IN(ctx_var, msg_ptr, field_name, type_urls, count, CONSTRAINT_ID)              \
        do {                                                                                                   \
            if ((msg_ptr)->has_##field_name) {                                                                 \
                const char *pbv_type_url = (const char *)(msg_ptr)->field_name.type_url;                       \
                size_t pbv_i;                                                                                  \
                for (pbv_i = 0; pbv_i < (count); ++pbv_i) {                                                    \
                    if (pbv_type_url && strcmp(pbv_type_url, (type_urls)[pbv_i]) == 0) {                       \
                        PB_VALIDATE_RECORD(ctx_var, CONSTRAINT_ID, "type_url in disallowed list");             \
                        if (PB_VALIDATE_SHOULD_EXIT(ctx_var)) return false;                                    \
                        break;                                                                                 \
                    }                                                                                          \
                }                                                                                              \
            }                                                                                                  \
        } while (0)

    /* Any held in a oneof arm: the arm being selected implies presence. */
    #define PB_VALIDATE_ONEOF_ANY_IN(ctx_var, msg_ptr, oneof_name, field_name, type_urls, count, CONSTRAINT_ID) \
        do {                                                                                                   \
            const char *pbv_type_url = (const char *)(msg_ptr)->oneof_name.field_name.type_url;                \
            bool pbv_valid = false;                                                                            \
            size_t pbv_i;                                                                                      \
            for (pbv_i = 0; pbv_i < (count); ++pbv_i) {                                                        \
                if (pbv_type_url && strcmp(pbv_type_url, (type_urls)[pbv_i]) == 0) {                           \
                    pbv_valid = true;                                                                          \
                    break;                                                                                     \
                }                                                                                              \
            }                                                                                                  \
            if (!pbv_valid) {                                                                                  \
                PB_VALIDATE_RECORD(ctx_var, CONSTRAINT_ID, "type_url not in allowed list");                    \
                if (PB_VALIDATE_SHOULD_EXIT(ctx_var)) return false;                                            \
            }                                                                                                  \
        } while (0)

    #define PB_VALIDATE_ONEOF_ANY_NOT_IN(ctx_var, msg_ptr, oneof_name, field_name, type_urls, count, CONSTRAINT_ID) \
        do {                                                                                                   \
            const char *pbv_type_url = (const char *)(msg_ptr)->oneof_name.field_name.type_url;                \
            size_t pbv_i;                                                                                      \
            for (pbv_i = 0; pbv_i < (count); ++pbv_i) {                                                        \
                if (pbv_type_url && strcmp(pbv_type_url, (type_urls)[pbv_i]) == 0) {                           \
                    PB_VALIDATE_RECORD(ctx_var, CONSTRAINT_ID, "type_url in disallowed list");                 \
                    if (PB_VALIDATE_SHOULD_EXIT(ctx_var)) return false;                                        \
                    break;                                                                                     \
                }                                                                                              \
            }                                                                                                  \
        } while (0)

    /* Timestamp field validation macros - these check google.protobuf.Timestamp against current time.
     * Note: These require <time.h> and may not work on all embedded platforms.
     */
    #define PB_VALIDATE_TIMESTAMP_GT_NOW(ctx_var, msg_ptr, field_name, CONSTRAINT_ID)                          \
        do {                                                                                                   \
            if ((msg_ptr)->has_##field_name) {                                                                 \
                time_t pbv_now = time(NULL);                                                                   \
                int64_t pbv_now_seconds = (int64_t)pbv_now;                                                    \
                if ((msg_ptr)->field_name.seconds <= pbv_now_seconds) {                                        \
                    PB_VALIDATE_RECORD(ctx_var, CONSTRAINT_ID, "timestamp must be after current time");        \
                    if (PB_VALIDATE_SHOULD_EXIT(ctx_var)) return false;                                        \
                }                                                                                              \
            }                                                                                                  \
        } while (0)

    #define PB_VALIDATE_TIMESTAMP_LT_NOW(ctx_var, msg_ptr, field_name, CONSTRAINT_ID)                          \
        do {                                                                                                   \
            if ((msg_ptr)->has_##field_name) {                                                                 \
                time_t pbv_now = time(NULL);                                                                   \
                int64_t pbv_now_seconds = (int64_t)pbv_now;                                                    \
                if ((msg_ptr)->field_name.seconds >= pbv_now_seconds) {                                        \
                    PB_VALIDATE_RECORD(ctx_var, CONSTRAINT_ID, "timestamp must be before current time");       \
                    if (PB_VALIDATE_SHOULD_EXIT(ctx_var)) return false;                                        \
                }                                                                                              \
            }                                                                                                  \
        } while (0)

    #define PB_VALIDATE_TIMESTAMP_WITHIN(ctx_var, msg_ptr, field_name, seconds_val, CONSTRAINT_ID)             \
        do {                                                                                                   \
            if ((msg_ptr)->has_##field_name) {                                                                 \
                time_t pbv_now = time(NULL);                                                                   \
                int64_t pbv_now_seconds = (int64_t)pbv_now;                                                    \
                int64_t pbv_diff = (msg_ptr)->field_name.seconds - pbv_now_seconds;                            \
                if (pbv_diff < 0) pbv_diff = -pbv_diff;                                                        \
                if (pbv_diff > (seconds_val)) {                                                                \
                    PB_VALIDATE_RECORD(ctx_var, CONSTRAINT_ID, "timestamp not within specified duration from now"); \
                    if (PB_VALIDATE_SHOULD_EXIT(ctx_var)) return false;                                        \
                }                                                                                              \
            }                                                                                                  \
        } while (0)

    /* String in/not_in validation macros.
     * These check if a string value is in or not in a list of allowed/forbidden values.
     */
    #define PB_VALIDATE_STR_IN(ctx_var, msg_ptr, field_name, values_arr, count, CONSTRAINT_ID)                 \
        do {                                                                                                   \
            bool pbv_valid = false;                                                                            \
            size_t pbv_i;                                                                                      \
            for (pbv_i = 0; pbv_i < (count); ++pbv_i) {                                                        \
                if (strcmp((msg_ptr)->field_name, (values_arr)[pbv_i]) == 0) {                                 \
                    pbv_valid = true;                                                                          \
                    break;                                                                                     \
                }                                                                                              \
            }                                                                                                  \
            if (!pbv_valid) {                                                                                  \
                PB_VALIDATE_RECORD(ctx_var, CONSTRAINT_ID, "Value must be one of allowed set");                \
                if (PB_VALIDATE_SHOULD_EXIT(ctx_var)) return false;                                            \
            }                                                                                                  \
        } while (0)

    #define PB_VALIDATE_STR_NOT_IN(ctx_var, msg_ptr, field_name, values_arr, count, CONSTRAINT_ID)             \
        do {                                                                                                   \
            size_t pbv_i;                                                                                      \
            for (pbv_i = 0; pbv_i < (count); ++pbv_i) {                                                        \
                if (strcmp((msg_ptr)->field_name, (values_arr)[pbv_i]) == 0) {                                 \
                    PB_VALIDATE_RECORD(ctx_var, CONSTRAINT_ID, "Value must not be one of forbidden set");      \
                    if (PB_VALIDATE_SHOULD_EXIT(ctx_var)) return false;                                        \
                    break;                                                                                     \
                }                                                                                              \
            }                                                                                                  \
        } while (0)

    /* Oneof switch/case macros for cleaner generated code. */
    #define PB_VALIDATE_ONEOF_BEGIN(ctx_var, msg_ptr, oneof_name)                                              \
        switch ((msg_ptr)->which_##oneof_name) {

    #define PB_VALIDATE_ONEOF_CASE(tag_name)                                                                   \
        case tag_name:

    #define PB_VALIDATE_ONEOF_CASE_END()                                                                       \
            break;

    #define PB_VALIDATE_ONEOF_DEFAULT()                                                                        \
        default:                                                                                               \
            break;

    #define PB_VALIDATE_ONEOF_END()                                                                            \
        }

    /* Logging hook for generated packet filters (<name>_udp / <name>_tcp),
     * printf-style. Default is a no-op; #define it before including the
     * generated code (or with -D) to route filter logs to your logger, e.g.
     *     #define PB_VALIDATE_FILTER_LOG(...) printf(__VA_ARGS__)
     */
    #ifndef PB_VALIDATE_FILTER_LOG
    #define PB_VALIDATE_FILTER_LOG(...) ((void)0)
    #endif

    /* Called once for every dropped packet, in every build, with the
     * filter's name and why it dropped the packet (both string literals),
     * just before the filter returns -1. Accepted packets never reach it.
     * By default it passes ONE string, "<filter>: drop: <reason>\n", built at
     * compile time, to PB_VALIDATE_FILTER_LOG, so a printf-style logger and a
     * one-argument logger (#define PB_VALIDATE_FILTER_LOG(msg) my_log(msg))
     * both work. Define it yourself to count drops or use another format.
     * Debug builds (PB_VALIDATE_DEBUG) also log every violated rule after it.
     */
    /* Where the drop happened, at the end of every drop line: " (camera.pb.c:412)",
     * the generated file and line that dropped the packet (a string literal, no run-time
     * cost). -DPB_VALIDATE_FILTER_NO_LOCATION leaves it out. */
    #ifndef PB_VALIDATE_FILTER_LOCATION
    #ifdef PB_VALIDATE_FILTER_NO_LOCATION
    #define PB_VALIDATE_FILTER_LOCATION ""
    #else
    #if defined(PB_VALIDATE_NO_LOCATION)
    #define PB_VALIDATE_FILTER_LOCATION ""
    #elif defined(__FILE_NAME__)
    #define PB_VALIDATE_FILTER_LOCATION " (" __FILE_NAME__ ":" PB_VALIDATE_STR(__LINE__) ")"
    #else
    #define PB_VALIDATE_FILTER_LOCATION " (" __FILE__ ":" PB_VALIDATE_STR(__LINE__) ")"
    #endif
    #endif
    #endif

    #ifndef PB_VALIDATE_FILTER_DROP
    #define PB_VALIDATE_FILTER_DROP(filter_name, reason) \
        PB_VALIDATE_FILTER_LOG(filter_name ": drop: " reason PB_VALIDATE_FILTER_LOCATION "\n")
    #endif

    /* Debug builds (PB_VALIDATE_DEBUG) only: called after the drop line for
     * every violated rule, with the drop reason (string literal) and the rule's
     * field path, rule id and message (strings at run time). The default formats
     * them printf-style through PB_VALIDATE_FILTER_LOG; with a one-argument
     * logger, define this too (or leave PB_VALIDATE_DEBUG off).
     */
    #ifndef PB_VALIDATE_FILTER_RULE
    #define PB_VALIDATE_FILTER_RULE(reason, field_path, rule_id, message) \
        PB_VALIDATE_FILTER_LOG("%s: %s %s: %s\n", (reason), (field_path), (rule_id), (message))
    #endif

    /* The hooks the generated filters call: the same as above, plus the `ctx`
     * the application passed to <name>_udp / <name>_tcp (may be NULL).
     *
     * To log with your own (ctx, message) function, define only this one:
     *     #define PB_VALIDATE_FILTER_LOG_CTX(ctx, msg) filter_error((ctx), (msg))
     * Every drop then calls it with ONE string, "<filter>: drop: <reason>\n".
     * Without it, drops go to PB_VALIDATE_FILTER_DROP / PB_VALIDATE_FILTER_LOG
     * above and ctx is not used. Define PB_VALIDATE_FILTER_DROP_CTX(ctx, filter,
     * reason) to take over completely (both are string literals).
     */
    #ifndef PB_VALIDATE_FILTER_DROP_CTX
    #ifdef PB_VALIDATE_FILTER_LOG_CTX
    #define PB_VALIDATE_FILTER_DROP_CTX(ctx, filter_name, reason) \
        PB_VALIDATE_FILTER_LOG_CTX((ctx), filter_name ": drop: " reason PB_VALIDATE_FILTER_LOCATION "\n")
    #else
    #define PB_VALIDATE_FILTER_DROP_CTX(ctx, filter_name, reason) \
        PB_VALIDATE_FILTER_DROP(filter_name, reason)
    #endif
    #endif

    /* PB_VALIDATE_FILTER_RULE with ctx: called after the drop line for every violated
     * rule (see PB_VALIDATE_FILTER_REASONS below).
     * With PB_VALIDATE_FILTER_LOG_CTX defined, every violated rule goes to it too,
     * as ONE string "<reason>: <field path> <rule id>: <message>\n" (joined at run
     * time in a stack buffer of PB_VALIDATE_RULE_LINE_LENGTH bytes, cut if longer),
     * so a (ctx, message) logger sees the drop line and the rules after it.
     * Otherwise ctx is dropped and PB_VALIDATE_FILTER_RULE is called. */
    #ifndef PB_VALIDATE_RULE_LINE_LENGTH
    #define PB_VALIDATE_RULE_LINE_LENGTH (PB_VALIDATE_MAX_PATH_LENGTH + PB_VALIDATE_MAX_MESSAGE_LENGTH + 96)
    #endif
    #ifdef PB_VALIDATE_FILTER_LOG_CTX
    static inline char *pb_validate_rule_line_put(char *out, char *end, const char *text)
    {
        while (text && *text && out < end)
            *out++ = *text++;
        return out;
    }

    /* "<reason>: <field_path> <rule_id>: <message>\n" into line[size], NUL-terminated;
     * an empty rule_id or message is left out with its separator. */
    static inline const char *pb_validate_rule_line(char *line, size_t size, const char *reason,
                                                    const char *field_path, const char *rule_id,
                                                    const char *message)
    {
        char *end = line + size - 2; /* room for "\n" and the NUL */
        char *out = pb_validate_rule_line_put(line, end, reason);
        out = pb_validate_rule_line_put(out, end, ": ");
        out = pb_validate_rule_line_put(out, end, field_path);
        if (rule_id && *rule_id)
        {
            out = pb_validate_rule_line_put(out, end, " ");
            out = pb_validate_rule_line_put(out, end, rule_id);
            out = pb_validate_rule_line_put(out, end, ":");
        }
        if (message && *message)
        {
            out = pb_validate_rule_line_put(out, end, " ");
            out = pb_validate_rule_line_put(out, end, message);
        }
        *out++ = '\n';
        *out = '\0';
        return line;
    }
    #endif
    #ifndef PB_VALIDATE_FILTER_RULE_CTX
    #ifdef PB_VALIDATE_FILTER_LOG_CTX
    #define PB_VALIDATE_FILTER_RULE_CTX(ctx, reason, field_path, rule_id, message)                     \
        do {                                                                                            \
            char pbv_rule_line[PB_VALIDATE_RULE_LINE_LENGTH];                                           \
            PB_VALIDATE_FILTER_LOG_CTX((ctx), pb_validate_rule_line(pbv_rule_line, sizeof(pbv_rule_line), \
                                       (reason), (field_path), (rule_id), (message)));                  \
        } while (0)
    #else
    #define PB_VALIDATE_FILTER_RULE_CTX(ctx, reason, field_path, rule_id, message) \
        PB_VALIDATE_FILTER_RULE(reason, field_path, rule_id, message)
    #endif
    #endif

    /* Why a packet was dropped, after its drop line: the violated rules (field path,
     * rule id, message) and, when pb_decode failed, nanopb's error and the byte it
     * stopped at. On by default in debug builds and whenever PB_VALIDATE_FILTER_LOG_CTX
     * is defined (also in release builds: the filter then runs the validator a second
     * time, with a violations buffer, only for a packet it drops; accepted packets
     * cost nothing extra). -DPB_VALIDATE_FILTER_NO_REASONS turns it off;
     * -DPB_VALIDATE_FILTER_REASONS turns it on with a printf-style PB_VALIDATE_FILTER_LOG.
     * The message a logger gets lives only during the call: copy it to keep it. */
    #if !defined(PB_VALIDATE_FILTER_REASONS) && !defined(PB_VALIDATE_FILTER_NO_REASONS) && \
        (defined(PB_VALIDATE_DEBUG) || defined(PB_VALIDATE_FILTER_LOG_CTX))
    #define PB_VALIDATE_FILTER_REASONS 1
    #endif
    #if defined(PB_VALIDATE_FILTER_NO_REASONS) && defined(PB_VALIDATE_FILTER_REASONS)
    #undef PB_VALIDATE_FILTER_REASONS
    #endif

    #ifdef PB_VALIDATE_FILTER_REASONS
    #include "pb_decode.h" /* pb_istream_t for pb_validate_filter_decode_error */

    /* Every violation of `violations` through PB_VALIDATE_FILTER_RULE_CTX, one line each:
     *   debug (PB_VALIDATE_DEBUG): field path, rule id, message with the values, and where
     *     the check is: "radio.Ping validation failed: inner.level uint32.lte: Value must be
     *     <= 10 (got 50) (radio_validate.c:20)"
     *   release: the field path and where only: "radio.Ping validation failed: inner.level
     *     (radio_validate.c:20)" */
    static inline void pb_validate_filter_report(void *ctx, const char *reason, const pb_violations_t *violations)
    {
        pb_size_t i;
        for (i = 0; i < violations->count; i++)
        {
            const pb_violation_t *v = &violations->violations[i];
            const char *message = v->message;
            char text[PB_VALIDATE_MAX_MESSAGE_LENGTH + 64];
            size_t n = 0;
            const char *part;
            const char *parts[4];
            size_t p;
    #ifdef PB_VALIDATE_DEBUG
            const char *rule_id = v->constraint_id;
            parts[0] = message ? message : "";
            parts[1] = v->where ? " (" : "";
    #else
            const char *rule_id = "";
            (void)message;
            parts[0] = "";
            parts[1] = v->where ? "(" : "";
    #endif
            parts[2] = v->where ? v->where : "";
            parts[3] = v->where ? ")" : "";
            for (p = 0; p < 4; p++)
                for (part = parts[p]; *part && n + 1 < sizeof(text); part++)
                    text[n++] = *part;
            text[n] = '\0';
            PB_VALIDATE_FILTER_RULE_CTX(ctx, reason, v->field_path, rule_id, text);
            (void)rule_id; /* the default hooks are empty */
            (void)text;
            (void)v;
        }
        if (violations->truncated)
            PB_VALIDATE_FILTER_RULE_CTX(ctx, reason, "...", "more", "more violations than PB_VALIDATE_MAX_VIOLATIONS");
        (void)ctx;
        (void)reason;
    }

    /* "123" into out[12]; returns out. */
    static inline const char *pb_validate_utoa(char *out, size_t value)
    {
        char digits[24];
        size_t n = 0, i = 0;
        do
        {
            digits[n++] = (char)('0' + value % 10);
            value /= 10;
        } while (value && n < sizeof(digits));
        while (n && i < 23)
            out[i++] = digits[--n];
        out[i] = '\0';
        return out;
    }

    /* pb_decode failed on `size` bytes: one line with nanopb's error and the byte
     * it stopped at, through PB_VALIDATE_FILTER_RULE_CTX:
     *     debug:   "<reason>: byte 24 of 26 pb_decode: string overflow"
     *     release: "<reason>: byte 24 of 26" */
    static inline void pb_validate_filter_decode_error(void *ctx, const char *reason, const pb_istream_t *stream,
                                                       size_t size)
    {
        char at[64];
        char number[24];
        size_t done = (stream->bytes_left <= size) ? size - stream->bytes_left : 0;
        at[0] = '\0';
        strcat(at, "byte ");
        strcat(at, pb_validate_utoa(number, done));
        strcat(at, " of ");
        strcat(at, pb_validate_utoa(number, size));
    #ifdef PB_VALIDATE_DEBUG
        PB_VALIDATE_FILTER_RULE_CTX(ctx, reason, at, "pb_decode", PB_GET_ERROR(stream));
    #else
        PB_VALIDATE_FILTER_RULE_CTX(ctx, reason, at, "", "");
    #endif
        (void)ctx;
        (void)reason;
        (void)stream;
    }
    #endif

    /* Rule types for internal use */
    typedef enum
    {
        PB_VALIDATE_RULE_REQUIRED,
        PB_VALIDATE_RULE_LT,
        PB_VALIDATE_RULE_LTE,
        PB_VALIDATE_RULE_GT,
        PB_VALIDATE_RULE_GTE,
        PB_VALIDATE_RULE_EQ,
        PB_VALIDATE_RULE_IN,
        PB_VALIDATE_RULE_NOT_IN,
        PB_VALIDATE_RULE_MIN_LEN,
        PB_VALIDATE_RULE_MAX_LEN,
        PB_VALIDATE_RULE_ASCII,
        PB_VALIDATE_RULE_PREFIX,
        PB_VALIDATE_RULE_SUFFIX,
        PB_VALIDATE_RULE_CONTAINS,
        PB_VALIDATE_RULE_EMAIL,
        PB_VALIDATE_RULE_HOSTNAME,
        PB_VALIDATE_RULE_IP,
        PB_VALIDATE_RULE_IPV4,
        PB_VALIDATE_RULE_IPV6,
        PB_VALIDATE_RULE_MIN_ITEMS,
        PB_VALIDATE_RULE_MAX_ITEMS,
        PB_VALIDATE_RULE_UNIQUE,
        PB_VALIDATE_RULE_ENUM_DEFINED,
        PB_VALIDATE_RULE_ONEOF_REQUIRED,
        PB_VALIDATE_RULE_REQUIRES,
        PB_VALIDATE_RULE_MUTEX,
        PB_VALIDATE_RULE_AT_LEAST
    } pb_validate_rule_type_t;

    /* Debug messages of the numeric rules: "<text> <limit> (got <value>)". */
    static inline const char *pb_validate_rule_text(pb_validate_rule_type_t rule)
    {
        switch (rule)
        {
        case PB_VALIDATE_RULE_LT: return "Value must be <";
        case PB_VALIDATE_RULE_LTE: return "Value must be <=";
        case PB_VALIDATE_RULE_GT: return "Value must be >";
        case PB_VALIDATE_RULE_GTE: return "Value must be >=";
        case PB_VALIDATE_RULE_EQ: return "Value must be";
        default: return "Value constraint failed, limit";
        }
    }

    /* Validation functions for primitive types */
    bool pb_validate_int32(int32_t value, const void *rule_data, pb_validate_rule_type_t rule_type);
    bool pb_validate_int64(int64_t value, const void *rule_data, pb_validate_rule_type_t rule_type);
    bool pb_validate_uint32(uint32_t value, const void *rule_data, pb_validate_rule_type_t rule_type);
    bool pb_validate_uint64(uint64_t value, const void *rule_data, pb_validate_rule_type_t rule_type);
    bool pb_validate_float(float value, const void *rule_data, pb_validate_rule_type_t rule_type);
    bool pb_validate_double(double value, const void *rule_data, pb_validate_rule_type_t rule_type);
    bool pb_validate_bool(bool value, const void *rule_data, pb_validate_rule_type_t rule_type);
    bool pb_validate_string(const char *value, pb_size_t length, const void *rule_data, pb_validate_rule_type_t rule_type);
    bool pb_validate_bytes(const pb_bytes_array_t *value, const void *rule_data, pb_validate_rule_type_t rule_type);
    bool pb_validate_enum(int value, const void *rule_data, pb_validate_rule_type_t rule_type);

    /* What the check macros use instead of FUNC(value, &expected, RULE_ENUM)
     * (FUNC one of the functions above, value converted to CTYPE first):
     * the same comparison, but RULE_ENUM is a constant in generated code, so
     * this folds to a single inline compare with no call on the accept path.
     * Rules other than LT/LTE/GT/GTE/EQ still go through FUNC. */
    #define PB_VALIDATE_COMPARE(FUNC, CTYPE, value, expected, RULE_ENUM)                                       \
        ((RULE_ENUM) == PB_VALIDATE_RULE_LT  ? (CTYPE)(value) <  (expected) :                                  \
         (RULE_ENUM) == PB_VALIDATE_RULE_LTE ? (CTYPE)(value) <= (expected) :                                  \
         (RULE_ENUM) == PB_VALIDATE_RULE_GT  ? (CTYPE)(value) >  (expected) :                                  \
         (RULE_ENUM) == PB_VALIDATE_RULE_GTE ? (CTYPE)(value) >= (expected) :                                  \
         (RULE_ENUM) == PB_VALIDATE_RULE_EQ  ? (CTYPE)(value) == (expected) :                                  \
         FUNC((value), &(expected), (RULE_ENUM)))

    /* pb_validate_string() for the check macros: the length and prefix rules
     * are done inline (rule_type is a constant there, so the switch folds
     * away and strlen of a literal prefix is computed at compile time);
     * every other rule calls pb_validate_string() itself. Same results. */
    static inline bool pb_validate_string_inline(const char *value, pb_size_t length,
                                                 const void *rule_data, pb_validate_rule_type_t rule_type)
    {
        if (!value)
            return rule_type != PB_VALIDATE_RULE_REQUIRED;
        switch (rule_type)
        {
        case PB_VALIDATE_RULE_MIN_LEN:
            return length >= *(const uint32_t *)rule_data;
        case PB_VALIDATE_RULE_MAX_LEN:
            return length <= *(const uint32_t *)rule_data;
        case PB_VALIDATE_RULE_PREFIX:
        {
            const char *prefix = (const char *)rule_data;
            size_t prefix_len = strlen(prefix);
            return length >= prefix_len && strncmp(value, prefix, prefix_len) == 0;
        }
        default:
            return pb_validate_string(value, length, rule_data, rule_type);
        }
    }

    /* Bytes pattern / set helpers. Generated code passes the expected bytes as
     * a plain array plus length, so no pb_bytes_array_t literal is needed.
     * rule_type is PB_VALIDATE_RULE_PREFIX, _SUFFIX or _CONTAINS.
     */
    bool pb_validate_bytes_pattern(const pb_byte_t *data, size_t size,
                                   const pb_byte_t *pattern, size_t pattern_size,
                                   pb_validate_rule_type_t rule_type);

    typedef struct pb_validate_bytes_item_s
    {
        const pb_byte_t *data;
        size_t size;
    } pb_validate_bytes_item_t;

    /* True if data[0..size) equals one of the items. */
    bool pb_validate_bytes_in(const pb_byte_t *data, size_t size,
                              const pb_validate_bytes_item_t *items, size_t count);

    /* Convenience helper for enum defined_only validation.
     * Returns true if 'value' is one of the provided enumeration values.
     */
    bool pb_validate_enum_defined_only(int value, const int *values, pb_size_t count);

    /* Helper function for validating string/bytes length during decode.
     * This is used by decode callbacks when the full string/bytes data is not stored.
     * For strings: validates length constraints (min_len, max_len).
     * For bytes: validates length constraints (min_len, max_len).
     * Returns true if the length passes validation, false otherwise.
     */
    bool pb_validate_string_length(pb_size_t length, pb_size_t min_len, pb_size_t max_len);
    bool pb_validate_bytes_length(pb_size_t length, pb_size_t min_len, pb_size_t max_len);

    /* Helper to obtain const char* and length from a pb_callback_t string field for validation.
     * Usage model: The application should set the callback's arg pointer to a buffer that
     * contains a NUL-terminated string after decoding. This helper simply exposes that
     * pointer for validation (no copying). Returns true if a valid pointer was obtained.
     * If the callback is NULL or arg is NULL, returns false (treated as empty / missing).
     */
    struct pb_callback_s; /* forward decl from pb.h */
    bool pb_read_callback_string(const struct pb_callback_s *callback, const char **out_str, pb_size_t *out_len);

    /* Helper functions for validation context path tracking (O(1) push/pop,
     * no string work -- see pb_validate_path_seg_t above). */
    bool pb_validate_context_push_field(pb_validate_context_t *ctx, const char *field_name);
    void pb_validate_context_pop_field(pb_validate_context_t *ctx);
    bool pb_validate_context_push_index(pb_validate_context_t *ctx, pb_size_t index);
    void pb_validate_context_pop_index(pb_validate_context_t *ctx);

    /* Record a violation using the context's current path stack, materializing
     * the dotted/bracketed path string only now (and only if the violation
     * will actually be stored, i.e. PB_VALIDATE_MAX_VIOLATIONS not yet hit).
     * This is what PB_VALIDATE_RECORD expands to; called directly by
     * generator-emitted code that doesn't go through one of the check macros
     * above (e.g. hand-emitted loops for repeated.items / in / not_in rules). */
    void pb_violations_record(pb_validate_context_t *ctx, const char *constraint_id, const char *message);

    /* The same, and where the check is ("radio_validate.c:42", a string literal or NULL):
     * what PB_VALIDATE_RECORD calls. */
    void pb_violations_record_at(pb_validate_context_t *ctx, const char *constraint_id, const char *message,
                                 const char *where);

    /* After a nested validator failed: puts this context's path in front of the
     * field paths of violations[first...] (what the nested validator recorded,
     * relative to its own message), so "level" becomes "inner.level" or
     * "items[1].level". Called by the PB_VALIDATE_NESTED_MSG_* macros. */
    void pb_validate_context_prefix(pb_validate_context_t *ctx, pb_size_t first);

#ifdef PB_VALIDATE_DEBUG
    /* Debug-only: like pb_violations_record, but formats the actual and
     * expected numeric values into the violation message
     * (e.g. "Value constraint failed (got 5000, expected <= 100)").
     * Only used by the macros/emitters that carry a comparable numeric
     * value (numeric rules, string length rules); everything else still
     * records a plain static message via pb_violations_record. */
    void PB_VALIDATE_ABI(pb_violations_record_numeric_at)(pb_validate_context_t *ctx, const char *constraint_id,
                                                          const char *base_message, double actual,
                                                          double expected, const char *where);
#endif

    /* Repeated field count helpers */
    static inline bool pb_validate_min_items(pb_size_t count, pb_size_t min_required)
    {
        return count >= min_required;
    }

    static inline bool pb_validate_max_items(pb_size_t count, pb_size_t max_allowed)
    {
        return count <= max_allowed;
    }

/* ---------------------------------------------------------------------------
 * Protocol filters (<protocol>_udp / _tcp from --protocol-filter)
 *
 * A packet is a google.protobuf.Any; its type_url names the message to decode
 * and validate. The generated filter holds one check function per message and
 * a table of routes; these functions read the outer Any and pick the route.
 * They use nanopb's pb_decode.c, so link it (nanopb's library holds both).
 * ------------------------------------------------------------------------- */

/* Levels of google.protobuf.Any resolved inside each other. Each level keeps
 * one decoded message on the stack (or, with PB_VALIDATE_FILTER_STATIC_BUFFERS,
 * in a static slot per level). Same value for every file of a build. */
#ifndef PB_VALIDATE_FILTER_MAX_ANY_DEPTH
#define PB_VALIDATE_FILTER_MAX_ANY_DEPTH 4
#endif

/* An encoded google.protobuf.Any, read in place: both fields point into the packet. */
typedef struct
{
    const char *type_url;     /* not NUL-terminated */
    size_t type_url_size;
    const pb_byte_t *value;   /* the encoded message the type_url names */
    size_t value_size;
} pb_filter_any_t;

/* Decodes and validates `value` as one message; 0 allows it, -1 drops it.
 * `ctx` is the application's context from <name>_udp / <name>_tcp (for the
 * drop log); `depth` is the number of Anys around it (0 for the packet itself). */
typedef int (*pb_filter_check_t)(void *ctx, const pb_byte_t *value, size_t value_size, int depth);

/* One message a type_url can name. */
typedef struct
{
    uint32_t hash;            /* pb_filter_type_hash() of type_name */
    const char *type_name;    /* full message name, e.g. "demo.payloads.Ping" */
    pb_filter_check_t check;
} pb_filter_route_t;

/* Reads the packet as an encoded google.protobuf.Any without copying it:
 * field 1 is type_url, field 2 is value, other fields are skipped, and the last
 * occurrence of a field wins, as with pb_decode. A missing field is empty.
 * Returns false if the packet is not a well-formed Any. */
bool pb_filter_read_any(const pb_byte_t *packet, size_t packet_size, pb_filter_any_t *any);

/* Hash of a message name ("demo.payloads.Ping": h = h * 31 + byte). The
 * generator writes the same hash into every route of the table. */
uint32_t pb_filter_type_hash(const char *type_name, size_t type_name_size);

/* The route whose type_name is the message name in `type_url` (the part after
 * the last '/', so any host prefix is accepted; the URL ends at a NUL or after
 * type_url_size bytes), or NULL if the protocol has no such message.
 * `routes` must be sorted by hash; the search is binary. */
const pb_filter_route_t *pb_filter_find_route(const pb_filter_route_t *routes, size_t route_count,
                                              const char *type_url, size_t type_url_size);

/* Encode/decode hook macros (optional) */
#ifdef PB_VALIDATE_BEFORE_ENCODE
#define pb_validate_encode(stream, msg_type, msg)                                                              \
    (pb_validate_##msg_type(msg, NULL) ? pb_encode(stream, msg_type##_fields, msg) : false)
#endif

#ifdef PB_VALIDATE_AFTER_DECODE
#define pb_validate_decode(stream, msg_type, msg)                                                              \
    (pb_decode(stream, msg_type##_fields, msg) && pb_validate_##msg_type(msg, NULL))
#endif

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* PB_VALIDATE_H_INCLUDED */
