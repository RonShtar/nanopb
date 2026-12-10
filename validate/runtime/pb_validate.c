/* pb_validate.c: Runtime support implementation for nanopb validation */

#include "pb_validate.h"
#include "pb_decode.h"
#include <string.h>
#include <stdio.h>

static bool is_valid_email(const char *s, size_t len);
static bool is_valid_hostname(const char *s, size_t len);
static bool is_valid_ipv4(const char *s, size_t len);
static bool is_valid_ipv6(const char *s, size_t len);

/* src (may be NULL) into dst[size], cut to size - 1 characters, always NUL-terminated.
 * (Not strncpy: gcc 8+ -Wstringop-truncation rejects it under -Werror.) */
static void copy_string(char *dst, size_t size, const char *src)
{
    size_t n = 0;
    while (src && n + 1 < size && src[n] != '\0')
    {
        dst[n] = src[n];
        n++;
    }
    dst[n] = '\0';
}

/* src (may be NULL) after the string in dst[size], cut to size - 1 characters in all. */
static void append_string(char *dst, size_t size, const char *src)
{
    size_t n = strlen(dst);
    if (n < size)
        copy_string(dst + n, size - n, src);
}

/* Initialize a violations structure */
void pb_violations_init(pb_violations_t *violations)
{
    if (violations)
    {
        violations->count = 0;
        violations->truncated = false;
        memset(violations->violations, 0, sizeof(violations->violations));
    }
}

/* Add a violation to the collection. field_path and message are copied into
 * the violation's own storage (never retained by pointer), so this is safe
 * to call with buffers -- including ctx->path_stack-derived strings -- that
 * do not outlive the call. */
bool pb_violations_add(pb_violations_t *violations,
                       const char *field_path,
                       const char *constraint_id,
                       const char *message)
{
    pb_violation_t *v;

    if (!violations)
        return false;

    if (violations->count >= PB_VALIDATE_MAX_VIOLATIONS)
    {
        violations->truncated = true;
        return false;
    }

    v = &violations->violations[violations->count];

    copy_string(v->field_path, sizeof(v->field_path), field_path);

    v->constraint_id = constraint_id;
    v->where = NULL;

#ifdef PB_VALIDATE_DEBUG
    copy_string(v->message, sizeof(v->message), message);
#else
    v->message = message;
#endif

    violations->count++;

    return true;
}

/* Materialize the context's current path stack into a dotted/bracketed
 * string, e.g. segments {"user"},{"emails"},{index 2} -> "user.emails[2]".
 * Called only when a violation is about to be recorded. */
static void pb_validate_context_format_path(const pb_validate_context_t *ctx, char *out, size_t out_size)
{
    size_t pos = 0;
    pb_size_t i;

    if (!out || out_size == 0)
        return;

    out[0] = '\0';

    if (!ctx)
        return;

    for (i = 0; i < ctx->path_depth && i < PB_VALIDATE_MAX_PATH_DEPTH && pos < out_size; i++)
    {
        const pb_validate_path_seg_t *seg = &ctx->path_stack[i];
        int n;

        if (seg->field_name)
        {
            n = snprintf(&out[pos], out_size - pos, (pos > 0) ? ".%s" : "%s", seg->field_name);
        }
        else
        {
            n = snprintf(&out[pos], out_size - pos, "[%u]", (unsigned int)seg->index);
        }

        if (n < 0)
            break;

        pos += (size_t)n;
        if (pos >= out_size)
        {
            pos = out_size - 1;
            break;
        }
    }
    if (ctx->path_depth > PB_VALIDATE_MAX_PATH_DEPTH)
        append_string(out, out_size, "[...]");
}

/* "<prefix>" + "." + path (no "." before "[2]" or an empty path), cut to size - 1. */
void pb_validate_context_prefix(pb_validate_context_t *ctx, pb_size_t first)
{
    char prefix[PB_VALIDATE_MAX_PATH_LENGTH];
    char joined[PB_VALIDATE_MAX_PATH_LENGTH];
    pb_size_t i;

    if (!ctx || !ctx->violations || ctx->path_depth == 0)
        return;
    pb_validate_context_format_path(ctx, prefix, sizeof(prefix));
    for (i = first; i < ctx->violations->count; i++)
    {
        char *path = ctx->violations->violations[i].field_path;
        copy_string(joined, sizeof(joined), prefix);
        if (path[0] != '\0' && path[0] != '[')
            append_string(joined, sizeof(joined), ".");
        append_string(joined, sizeof(joined), path);
        copy_string(path, sizeof(ctx->violations->violations[i].field_path), joined);
    }
}

/* Push a field name segment onto the path stack (O(1), no string work). */
bool pb_validate_context_push_field(pb_validate_context_t *ctx, const char *field_name)
{
    if (!ctx)
        return false;
    if (!ctx->violations)
        return true; /* no paths to report: nothing to track */
    /* Deeper than PB_VALIDATE_MAX_PATH_DEPTH: counted, not stored; the path then
     * ends in "..." (never a failed check without a violation, never a pop of the
     * wrong segment). */
    if (ctx->path_depth < PB_VALIDATE_MAX_PATH_DEPTH)
    {
        ctx->path_stack[ctx->path_depth].field_name = field_name;
        ctx->path_stack[ctx->path_depth].index = 0;
    }
    ctx->path_depth++;

    return true;
}

/* Pop the most recently pushed path segment. */
void pb_validate_context_pop_field(pb_validate_context_t *ctx)
{
    if (ctx && ctx->violations && ctx->path_depth > 0)
        ctx->path_depth--;
}

/* Push an array index segment onto the path stack (O(1), no string work). */
bool pb_validate_context_push_index(pb_validate_context_t *ctx, pb_size_t index)
{
    if (!ctx)
        return false;
    if (!ctx->violations)
        return true;
    if (ctx->path_depth < PB_VALIDATE_MAX_PATH_DEPTH)
    {
        ctx->path_stack[ctx->path_depth].field_name = NULL;
        ctx->path_stack[ctx->path_depth].index = index;
    }
    ctx->path_depth++;

    return true;
}

/* Pop the most recently pushed path segment. */
void pb_validate_context_pop_index(pb_validate_context_t *ctx)
{
    if (ctx && ctx->violations && ctx->path_depth > 0)
        ctx->path_depth--;
}

/* Record a violation using the context's current path stack. The
 * truncation check happens first so a violation that will be discarded
 * never pays the (failure-path-only) cost of materializing a path. */
void pb_violations_record(pb_validate_context_t *ctx, const char *constraint_id, const char *message)
{
    pb_violations_record_at(ctx, constraint_id, message, NULL);
}

void pb_violations_record_at(pb_validate_context_t *ctx, const char *constraint_id, const char *message,
                             const char *where)
{
    char path[PB_VALIDATE_MAX_PATH_LENGTH];

    if (!ctx)
        return;
    ctx->failed = true;
    if (!ctx->violations)
        return;

    if (ctx->violations->count >= PB_VALIDATE_MAX_VIOLATIONS)
    {
        ctx->violations->truncated = true;
        return;
    }

    pb_validate_context_format_path(ctx, path, sizeof(path));
    if (pb_violations_add(ctx->violations, path, constraint_id, message))
        ctx->violations->violations[ctx->violations->count - 1].where = where;
}

#ifdef PB_VALIDATE_DEBUG
/* Debug-only: format actual/expected numeric values into the violation
 * message. Values are carried as double for a single implementation
 * covering every numeric rule type; this trades exact int64/uint64
 * precision at extreme magnitudes for a much smaller surface, which is
 * an acceptable tradeoff for a human-readable debug message. */
void PB_VALIDATE_ABI(pb_violations_record_numeric_at)(pb_validate_context_t *ctx, const char *constraint_id,
                                                      const char *base_message, double actual, double expected,
                                                      const char *where)
{
    char buf[PB_VALIDATE_MAX_MESSAGE_LENGTH];
    if (ctx && !ctx->violations)
    {
        ctx->failed = true; /* nothing to format the message for */
        return;
    }
    snprintf(buf, sizeof(buf), "%s %g (got %g)", base_message, expected, actual);
    pb_violations_record_at(ctx, constraint_id, buf, where);
}
#endif

/* Helper function to check if a value is in a list */
static bool value_in_list(const void *value, const void *list, pb_size_t count, size_t elem_size)
{
    const uint8_t *list_bytes = (const uint8_t *)list;
    pb_size_t i;
    for (i = 0; i < count; i++)
    {
        if (memcmp(value, list_bytes + i * elem_size, elem_size) == 0)
            return true;
    }
    return false;
}

/* Validation functions for int32 */
bool pb_validate_int32(int32_t value, const void *rule_data, pb_validate_rule_type_t rule_type)
{
    switch (rule_type)
    {
    case PB_VALIDATE_RULE_LT:
        return value < *(const int32_t *)rule_data;
    case PB_VALIDATE_RULE_LTE:
        return value <= *(const int32_t *)rule_data;
    case PB_VALIDATE_RULE_GT:
        return value > *(const int32_t *)rule_data;
    case PB_VALIDATE_RULE_GTE:
        return value >= *(const int32_t *)rule_data;
    case PB_VALIDATE_RULE_EQ:
        return value == *(const int32_t *)rule_data;
    case PB_VALIDATE_RULE_IN:
    {
        const struct
        {
            const int32_t *values;
            pb_size_t count;
        } *in_data = rule_data;
        return value_in_list(&value, in_data->values, in_data->count, sizeof(int32_t));
    }
    case PB_VALIDATE_RULE_NOT_IN:
    {
        const struct
        {
            const int32_t *values;
            pb_size_t count;
        } *not_in_data = rule_data;
        return !value_in_list(&value, not_in_data->values, not_in_data->count, sizeof(int32_t));
    }
    default:
        return true;
    }
}

/* Validation functions for int64 */
bool pb_validate_int64(int64_t value, const void *rule_data, pb_validate_rule_type_t rule_type)
{
    switch (rule_type)
    {
    case PB_VALIDATE_RULE_LT:
        return value < *(const int64_t *)rule_data;
    case PB_VALIDATE_RULE_LTE:
        return value <= *(const int64_t *)rule_data;
    case PB_VALIDATE_RULE_GT:
        return value > *(const int64_t *)rule_data;
    case PB_VALIDATE_RULE_GTE:
        return value >= *(const int64_t *)rule_data;
    case PB_VALIDATE_RULE_EQ:
        return value == *(const int64_t *)rule_data;
    case PB_VALIDATE_RULE_IN:
    {
        const struct
        {
            const int64_t *values;
            pb_size_t count;
        } *in_data = rule_data;
        return value_in_list(&value, in_data->values, in_data->count, sizeof(int64_t));
    }
    case PB_VALIDATE_RULE_NOT_IN:
    {
        const struct
        {
            const int64_t *values;
            pb_size_t count;
        } *not_in_data = rule_data;
        return !value_in_list(&value, not_in_data->values, not_in_data->count, sizeof(int64_t));
    }
    default:
        return true;
    }
}

/* Validation functions for uint32 */
bool pb_validate_uint32(uint32_t value, const void *rule_data, pb_validate_rule_type_t rule_type)
{
    switch (rule_type)
    {
    case PB_VALIDATE_RULE_LT:
        return value < *(const uint32_t *)rule_data;
    case PB_VALIDATE_RULE_LTE:
        return value <= *(const uint32_t *)rule_data;
    case PB_VALIDATE_RULE_GT:
        return value > *(const uint32_t *)rule_data;
    case PB_VALIDATE_RULE_GTE:
        return value >= *(const uint32_t *)rule_data;
    case PB_VALIDATE_RULE_EQ:
        return value == *(const uint32_t *)rule_data;
    case PB_VALIDATE_RULE_IN:
    {
        const struct
        {
            const uint32_t *values;
            pb_size_t count;
        } *in_data = rule_data;
        return value_in_list(&value, in_data->values, in_data->count, sizeof(uint32_t));
    }
    case PB_VALIDATE_RULE_NOT_IN:
    {
        const struct
        {
            const uint32_t *values;
            pb_size_t count;
        } *not_in_data = rule_data;
        return !value_in_list(&value, not_in_data->values, not_in_data->count, sizeof(uint32_t));
    }
    default:
        return true;
    }
}

/* Validation functions for uint64 */
bool pb_validate_uint64(uint64_t value, const void *rule_data, pb_validate_rule_type_t rule_type)
{
    switch (rule_type)
    {
    case PB_VALIDATE_RULE_LT:
        return value < *(const uint64_t *)rule_data;
    case PB_VALIDATE_RULE_LTE:
        return value <= *(const uint64_t *)rule_data;
    case PB_VALIDATE_RULE_GT:
        return value > *(const uint64_t *)rule_data;
    case PB_VALIDATE_RULE_GTE:
        return value >= *(const uint64_t *)rule_data;
    case PB_VALIDATE_RULE_EQ:
        return value == *(const uint64_t *)rule_data;
    case PB_VALIDATE_RULE_IN:
    {
        const struct
        {
            const uint64_t *values;
            pb_size_t count;
        } *in_data = rule_data;
        return value_in_list(&value, in_data->values, in_data->count, sizeof(uint64_t));
    }
    case PB_VALIDATE_RULE_NOT_IN:
    {
        const struct
        {
            const uint64_t *values;
            pb_size_t count;
        } *not_in_data = rule_data;
        return !value_in_list(&value, not_in_data->values, not_in_data->count, sizeof(uint64_t));
    }
    default:
        return true;
    }
}

/* Validation functions for float */
bool pb_validate_float(float value, const void *rule_data, pb_validate_rule_type_t rule_type)
{
    switch (rule_type)
    {
    case PB_VALIDATE_RULE_LT:
        return value < *(const float *)rule_data;
    case PB_VALIDATE_RULE_LTE:
        return value <= *(const float *)rule_data;
    case PB_VALIDATE_RULE_GT:
        return value > *(const float *)rule_data;
    case PB_VALIDATE_RULE_GTE:
        return value >= *(const float *)rule_data;
    case PB_VALIDATE_RULE_EQ:
        return value == *(const float *)rule_data;
    case PB_VALIDATE_RULE_IN:
    {
        const struct
        {
            const float *values;
            pb_size_t count;
        } *in_data = rule_data;
        pb_size_t i;
        for (i = 0; i < in_data->count; i++)
        {
            if (value == in_data->values[i])
                return true;
        }
        return false;
    }
    case PB_VALIDATE_RULE_NOT_IN:
    {
        const struct
        {
            const float *values;
            pb_size_t count;
        } *not_in_data = rule_data;
        pb_size_t i;
        for (i = 0; i < not_in_data->count; i++)
        {
            if (value == not_in_data->values[i])
                return false;
        }
        return true;
    }
    default:
        return true;
    }
}

/* Validation functions for double */
bool pb_validate_double(double value, const void *rule_data, pb_validate_rule_type_t rule_type)
{
    switch (rule_type)
    {
    case PB_VALIDATE_RULE_LT:
        return value < *(const double *)rule_data;
    case PB_VALIDATE_RULE_LTE:
        return value <= *(const double *)rule_data;
    case PB_VALIDATE_RULE_GT:
        return value > *(const double *)rule_data;
    case PB_VALIDATE_RULE_GTE:
        return value >= *(const double *)rule_data;
    case PB_VALIDATE_RULE_EQ:
        return value == *(const double *)rule_data;
    case PB_VALIDATE_RULE_IN:
    {
        const struct
        {
            const double *values;
            pb_size_t count;
        } *in_data = rule_data;
        pb_size_t i;
        for (i = 0; i < in_data->count; i++)
        {
            if (value == in_data->values[i])
                return true;
        }
        return false;
    }
    case PB_VALIDATE_RULE_NOT_IN:
    {
        const struct
        {
            const double *values;
            pb_size_t count;
        } *not_in_data = rule_data;
        pb_size_t i;
        for (i = 0; i < not_in_data->count; i++)
        {
            if (value == not_in_data->values[i])
                return false;
        }
        return true;
    }
    default:
        return true;
    }
}

/* Validation function for bool */
bool pb_validate_bool(bool value, const void *rule_data, pb_validate_rule_type_t rule_type)
{
    switch (rule_type)
    {
    case PB_VALIDATE_RULE_EQ:
        return value == *(const bool *)rule_data;
    default:
        return true;
    }
}

/* Validation function for strings */
bool pb_validate_string(const char *value, pb_size_t length, const void *rule_data, pb_validate_rule_type_t rule_type)
{
    if (!value)
        return rule_type != PB_VALIDATE_RULE_REQUIRED;

    switch (rule_type)
    {
    case PB_VALIDATE_RULE_MIN_LEN:
        return length >= *(const uint32_t *)rule_data;
    case PB_VALIDATE_RULE_MAX_LEN:
        return length <= *(const uint32_t *)rule_data;
    case PB_VALIDATE_RULE_EQ:
    {
        const char *expected = (const char *)rule_data;
        return strcmp(value, expected) == 0;
    }
    case PB_VALIDATE_RULE_PREFIX:
    {
        const char *prefix = (const char *)rule_data;
        size_t prefix_len = strlen(prefix);
        return length >= prefix_len && strncmp(value, prefix, prefix_len) == 0;
    }
    case PB_VALIDATE_RULE_SUFFIX:
    {
        const char *suffix = (const char *)rule_data;
        size_t suffix_len = strlen(suffix);
        return length >= suffix_len && strcmp(value + length - suffix_len, suffix) == 0;
    }
    case PB_VALIDATE_RULE_CONTAINS:
    {
        const char *substring = (const char *)rule_data;
        return strstr(value, substring) != NULL;
    }
    case PB_VALIDATE_RULE_ASCII:
    {
        pb_size_t i;
        for (i = 0; i < length; i++)
        {
            if ((unsigned char)value[i] > 127)
                return false;
        }
        return true;
    }
    case PB_VALIDATE_RULE_EMAIL:
        return is_valid_email(value, length);
    case PB_VALIDATE_RULE_HOSTNAME:
        return is_valid_hostname(value, length);
    case PB_VALIDATE_RULE_IPV4:
        return is_valid_ipv4(value, length);
    case PB_VALIDATE_RULE_IPV6:
        return is_valid_ipv6(value, length);
    case PB_VALIDATE_RULE_IP:
        return is_valid_ipv4(value, length) || is_valid_ipv6(value, length);
    case PB_VALIDATE_RULE_IN:
    {
        const struct
        {
            const char *const *values;
            pb_size_t count;
        } *in_data = rule_data;
        pb_size_t i;
        for (i = 0; i < in_data->count; i++)
        {
            if (strcmp(value, in_data->values[i]) == 0)
                return true;
        }
        return false;
    }
    case PB_VALIDATE_RULE_NOT_IN:
    {
        const struct
        {
            const char *const *values;
            pb_size_t count;
        } *not_in_data = rule_data;
        pb_size_t i;
        for (i = 0; i < not_in_data->count; i++)
        {
            if (strcmp(value, not_in_data->values[i]) == 0)
                return false;
        }
        return true;
    }
    default:
        return true;
    }
}

/* Validation function for bytes */
bool pb_validate_bytes(const pb_bytes_array_t *value, const void *rule_data, pb_validate_rule_type_t rule_type)
{
    if (!value)
        return rule_type != PB_VALIDATE_RULE_REQUIRED;

    switch (rule_type)
    {
    case PB_VALIDATE_RULE_MIN_LEN:
        return value->size >= *(const uint32_t *)rule_data;
    case PB_VALIDATE_RULE_MAX_LEN:
        return value->size <= *(const uint32_t *)rule_data;
    case PB_VALIDATE_RULE_EQ:
    {
        const pb_bytes_array_t *expected = (const pb_bytes_array_t *)rule_data;
        return value->size == expected->size &&
               memcmp(value->bytes, expected->bytes, value->size) == 0;
    }
    case PB_VALIDATE_RULE_PREFIX:
    {
        const pb_bytes_array_t *prefix = (const pb_bytes_array_t *)rule_data;
        return value->size >= prefix->size &&
               memcmp(value->bytes, prefix->bytes, prefix->size) == 0;
    }
    case PB_VALIDATE_RULE_SUFFIX:
    {
        const pb_bytes_array_t *suffix = (const pb_bytes_array_t *)rule_data;
        return value->size >= suffix->size &&
               memcmp(value->bytes + value->size - suffix->size, suffix->bytes, suffix->size) == 0;
    }
    case PB_VALIDATE_RULE_CONTAINS:
    {
        const pb_bytes_array_t *pattern = (const pb_bytes_array_t *)rule_data;
        pb_size_t i;
        if (pattern->size > value->size)
            return false;

        for (i = 0; i <= value->size - pattern->size; i++)
        {
            if (memcmp(value->bytes + i, pattern->bytes, pattern->size) == 0)
                return true;
        }
        return false;
    }
    default:
        return true;
    }
}

/* Prefix / suffix / contains on raw bytes (see pb_validate.h) */
bool pb_validate_bytes_pattern(const pb_byte_t *data, size_t size,
                               const pb_byte_t *pattern, size_t pattern_size,
                               pb_validate_rule_type_t rule_type)
{
    size_t i;

    if (pattern_size > size)
        return false;

    switch (rule_type)
    {
    case PB_VALIDATE_RULE_PREFIX:
        return pattern_size == 0 || memcmp(data, pattern, pattern_size) == 0;
    case PB_VALIDATE_RULE_SUFFIX:
        return pattern_size == 0 || memcmp(data + (size - pattern_size), pattern, pattern_size) == 0;
    case PB_VALIDATE_RULE_CONTAINS:
        if (pattern_size == 0)
            return true;
        for (i = 0; i + pattern_size <= size; i++)
        {
            if (memcmp(data + i, pattern, pattern_size) == 0)
                return true;
        }
        return false;
    default:
        return true;
    }
}

bool pb_validate_bytes_in(const pb_byte_t *data, size_t size,
                          const pb_validate_bytes_item_t *items, size_t count)
{
    size_t i;
    for (i = 0; i < count; i++)
    {
        if (items[i].size == size && (size == 0 || memcmp(data, items[i].data, size) == 0))
            return true;
    }
    return false;
}

/* Validation function for enums */
bool pb_validate_enum(int value, const void *rule_data, pb_validate_rule_type_t rule_type)
{
    switch (rule_type)
    {
    case PB_VALIDATE_RULE_EQ:
        return value == *(const int *)rule_data;
    case PB_VALIDATE_RULE_IN:
    {
        const struct
        {
            const int *values;
            pb_size_t count;
        } *in_data = rule_data;
        return value_in_list(&value, in_data->values, in_data->count, sizeof(int));
    }
    case PB_VALIDATE_RULE_NOT_IN:
    {
        const struct
        {
            const int *values;
            pb_size_t count;
        } *not_in_data = rule_data;
        return !value_in_list(&value, not_in_data->values, not_in_data->count, sizeof(int));
    }
    case PB_VALIDATE_RULE_ENUM_DEFINED:
    {
        const struct
        {
            const int *values;
            pb_size_t count;
        } *defined_values = rule_data;
        return value_in_list(&value, defined_values->values, defined_values->count, sizeof(int));
    }
    default:
        return true;
    }
}

/* Public helper for enum defined_only rule */
bool pb_validate_enum_defined_only(int value, const int *values, pb_size_t count)
{
    if (!values || count == 0)
        return true; /* If no list provided, treat as valid to avoid false negatives */
    return value_in_list(&value, values, count, sizeof(int));
}

/* Helper function for validating string length during decode callbacks.
 * Used when the full string data is not stored (callback fields).
 * min_len: minimum allowed length (0 = no minimum)
 * max_len: maximum allowed length (0 = no maximum)
 * Returns true if length is within bounds, false otherwise.
 */
bool pb_validate_string_length(pb_size_t length, pb_size_t min_len, pb_size_t max_len)
{
    if (min_len > 0 && length < min_len)
        return false;
    if (max_len > 0 && length > max_len)
        return false;
    return true;
}

/* Helper function for validating bytes length during decode callbacks.
 * Used when the full bytes data is not stored (callback fields).
 * min_len: minimum allowed length (0 = no minimum)
 * max_len: maximum allowed length (0 = no maximum)
 * Returns true if length is within bounds, false otherwise.
 */
bool pb_validate_bytes_length(pb_size_t length, pb_size_t min_len, pb_size_t max_len)
{
    if (min_len > 0 && length < min_len)
        return false;
    if (max_len > 0 && length > max_len)
        return false;
    return true;
}


/* Helper: read NUL-terminated string pointer from pb_callback_t.
 * Assumptions:
 * - For decoded messages, user provided a decode callback that stores pointer
 *   to buffer in callback->arg OR uses default callback where arg is the buffer.
 * - We do not invoke the function pointer; this is a lightweight accessor.
 * - If pointer unavailable, we return false.
 */
bool pb_read_callback_string(const struct pb_callback_s *callback, const char **out_str, pb_size_t *out_len)
{
    const char *p;
    size_t len = 0;
    if (!callback || !out_str || !out_len)
        return false;
    /* pb_callback_t defined in pb.h as struct pb_callback_s { bool (*func)(pb_istream_t*, pb_ostream_t*, const pb_field_t*, void**); void *arg; } (typical).
       We rely only on arg. */
    p = (const char *)callback->arg;
    if (!p)
        return false;
    /* Ensure NUL-termination within reasonable bounds: scan up to PB_VALIDATE_MAX_MESSAGE_LENGTH */
    while (p[len] != '\0')
    {
        if (len >= PB_VALIDATE_MAX_MESSAGE_LENGTH)
        {
            /* Treat overly long as failure */
            return false;
        }
        len++;
    }
    *out_str = p;
    *out_len = (pb_size_t)len;
    return true;
}

/* --- Additional string constraint helpers --------------------------------- */

/* Character classes for the format rules, without <ctype.h>: these are the
 * "C" locale classes (isdigit is defined this way in every locale), and an
 * inline range check avoids a library call per character. */
static bool is_dec_digit(char c)
{
    return c >= '0' && c <= '9';
}

static bool is_ascii_alnum(unsigned char c)
{
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

static bool is_valid_hostname_label(const char *s, size_t len)
{
    size_t i;
    if (len == 0 || len > 63)
        return false;
    /* First and last cannot be '-' */
    if (s[0] == '-' || s[len - 1] == '-')
        return false;
    for (i = 0; i < len; i++)
    {
        unsigned char c = (unsigned char)s[i];
        if (c > 127)
            return false; /* ASCII only */
        if (!(is_ascii_alnum(c) || c == '-'))
            return false;
    }
    return true;
}

static bool is_valid_hostname(const char *s, size_t len)
{
    size_t start = 0;
    size_t i;
    if (!s || len == 0 || len > 253)
        return false;
    /* Cannot start or end with '.' and no consecutive dots */
    if (s[0] == '.' || s[len - 1] == '.')
        return false;
    for (i = 0; i <= len; i++)
    {
        if (i == len || s[i] == '.')
        {
            if (i == start) /* empty label => consecutive dots */
                return false;
            if (!is_valid_hostname_label(&s[start], i - start))
                return false;
            start = i + 1;
        }
        else if ((unsigned char)s[i] <= 32 || (unsigned char)s[i] == 127)
        {
            return false; /* no spaces or control chars */
        }
    }
    return true;
}

static bool is_valid_email(const char *s, size_t len)
{
    size_t at_pos = (size_t)-1;
    size_t lstart = 0, lend;
    size_t i;
    if (!s || len < 3) /* a@b minimal */
        return false;
    /* Basic checks: single '@', non-empty local & domain, no spaces */
    for (i = 0; i < len; i++)
    {
        unsigned char c = (unsigned char)s[i];
        if (c <= 32 || c == 127)
            return false; /* space/control not allowed */
        if (s[i] == '@')
        {
            if (at_pos != (size_t)-1)
                return false; /* multiple @ */
            at_pos = i;
        }
    }
    if (at_pos == (size_t)-1 || at_pos == 0 || at_pos == len - 1)
        return false;
    /* Local part basic validity: cannot start/end with '.', no consecutive '..' */
    lend = at_pos;
    if (s[lstart] == '.' || s[lend - 1] == '.')
        return false;
    for (i = lstart + 1; i < lend; i++)
    {
        if (s[i] == '.' && s[i - 1] == '.')
            return false;
    }
    /* Domain part must be a valid hostname */
    return is_valid_hostname(&s[at_pos + 1], len - at_pos - 1);
}

static bool parse_uint_dotted_segment(const char *s, size_t len, int *out)
{
    int value = 0;
    size_t i;
    if (len == 0)
        return false;
    for (i = 0; i < len; i++)
    {
        if (!is_dec_digit(s[i]))
            return false;
        value = value * 10 + (s[i] - '0');
        if (value > 255)
            return false;
    }
    *out = value;
    return true;
}

static bool is_valid_ipv4(const char *s, size_t len)
{
    size_t start = 0;
    int parts = 0;
    size_t i;
    if (!s || len < 7 || len > 15)
        return false;
    for (i = 0; i <= len; i++)
    {
        if (i == len || s[i] == '.')
        {
            int v;
            if (parts > 3)
                return false;
            if (i == start)
                return false; /* empty */
            if (!parse_uint_dotted_segment(&s[start], i - start, &v))
                return false;
            parts++;
            start = i + 1;
        }
        else if (!is_dec_digit(s[i]))
        {
            return false;
        }
    }
    return parts == 4;
}

static bool is_hex_digit(char c)
{
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

static bool is_valid_ipv6(const char *s, size_t len)
{
    size_t i = 0, start = 0;
    int hextets = 0;
    bool compress = false;
    bool after_compress = false; /* the previous token was a "::" */
    if (!s || len < 2)
        return false;

    if (s[i] == ':')
    {
        if (i + 1 >= len || s[i + 1] != ':')
            return false;
        i += 2;
        start = i;
        compress = true; /* leading :: */
        after_compress = true;
        if (i == len)
            return true; /* "::" only (all zeros) */
    }

    while (i <= len)
    {
        if (i == len || s[i] == ':')
        {
            bool has_dot = false;
            size_t seglen;
            size_t k;
            if (i == start)
            {
                if (i == len)
                {
                    /* The string ends in ':'. That is only fine as the end of
                     * "::" (e.g. "1::"); a single trailing colon ("1:2:") is
                     * malformed. */
                    if (after_compress)
                        break;
                    return false;
                }
                /* empty, must be '::' */
                if (compress)
                    return false; /* second '::' not allowed */
                compress = true;
                after_compress = true;
                i++;
                start = i; /* skip second ':' */
                continue;
            }
            after_compress = false;

            /* Check if this segment is IPv4 tail */
            for (k = start; k < i; k++)
            {
                if (s[k] == '.')
                {
                    has_dot = true;
                    break;
                }
            }
            if (has_dot)
            {
                if (!is_valid_ipv4(&s[start], i - start))
                    return false;
                hextets += 2; /* IPv4 part equals two hextets */
                start = i + 1;
                break; /* IPv4 must be the last part */
            }

            seglen = i - start;
            if (seglen == 0 || seglen > 4)
                return false;
            for (k = start; k < i; k++)
            {
                if (!is_hex_digit(s[k]))
                    return false;
            }
            hextets++;
            start = i + 1;
        }
        i++;
    }

    if (start <= len)
    {
        /* If there is trailing part after last ':' already processed above */
    }

    if (compress)
        return hextets < 8; /* at least one compressed */
    return hextets == 8;
}

/* ---------------------------------------------------------------------------
 * Protocol filters
 * ------------------------------------------------------------------------- */

bool pb_filter_read_any(const pb_byte_t *packet, size_t packet_size, pb_filter_any_t *any)
{
    pb_istream_t stream = pb_istream_from_buffer(packet, packet_size);
    pb_wire_type_t wire_type;
    uint32_t tag;
    bool eof = false;

    any->type_url = "";
    any->type_url_size = 0;
    any->value = packet;
    any->value_size = 0;

    while (pb_decode_tag(&stream, &wire_type, &tag, &eof))
    {
        if (tag == 1 || tag == 2)
        {
            uint32_t size;
            const pb_byte_t *start;

            if (wire_type != PB_WT_STRING || !pb_decode_varint32(&stream, &size) || size > stream.bytes_left)
                return false;
            start = packet + (packet_size - stream.bytes_left);
            if (tag == 1)
            {
                any->type_url = (const char *)start;
                any->type_url_size = size;
            }
            else
            {
                any->value = start;
                any->value_size = size;
            }
            if (!pb_read(&stream, NULL, size))
                return false;
        }
        else if (!pb_skip_field(&stream, wire_type))
        {
            return false;
        }
    }
    return eof; /* false: the packet ended inside a tag */
}

uint32_t pb_filter_type_hash(const char *type_name, size_t type_name_size)
{
    uint32_t hash = 0;
    size_t i;

    for (i = 0; i < type_name_size; i++)
        hash = hash * 31u + (uint32_t)(uint8_t)type_name[i];
    return hash;
}

const pb_filter_route_t *pb_filter_find_route(const pb_filter_route_t *routes, size_t route_count,
                                              const char *type_url, size_t type_url_size)
{
    const char *name = type_url;
    size_t name_size;
    size_t end = 0;
    size_t low = 0;
    size_t high = route_count;
    uint32_t hash;

    /* "type.googleapis.com/pkg.Msg" -> "pkg.Msg" */
    while (end < type_url_size && type_url[end] != '\0')
    {
        if (type_url[end] == '/')
            name = type_url + end + 1;
        end++;
    }
    name_size = (size_t)(type_url + end - name);
    hash = pb_filter_type_hash(name, name_size);

    /* The first route with this hash, then every route that shares it. */
    while (low < high)
    {
        size_t middle = low + (high - low) / 2;
        if (routes[middle].hash < hash)
            low = middle + 1;
        else
            high = middle;
    }
    for (; low < route_count && routes[low].hash == hash; low++)
    {
        const char *type_name = routes[low].type_name;
        if (strncmp(type_name, name, name_size) == 0 && type_name[name_size] == '\0')
            return &routes[low];
    }
    return NULL;
}
