/*
 * MSISDN Apache Kit 1.0.0 / 2026-10-21
 * Existing-file patch edition: MSISDNForwarding On only.
 * Restores a ClientHello by removing a transit-inserted extension 1000.
 * No TLS cryptographic verification is disabled.
 * MSISDN is untrusted metadata, not authentication or payment approval.
 */
#include "httpd.h"
#include "http_config.h"
#include "http_connection.h"
#include "http_request.h"
#include "http_log.h"
#include "util_filter.h"
#include "apr_tables.h"
#include "apr_buckets.h"
#include "apr_strings.h"
#include <string.h>
#include <strings.h>
#include <stdlib.h>

module AP_MODULE_DECLARE_DATA msisdn_module;
APLOG_USE_MODULE(msisdn);

typedef struct {
    int enabled;
} server_cfg;

typedef struct {
    char number[13];
    char host[256];
    unsigned char *wire;
    size_t len, cap, need;
    int passthrough, eof, hellos;
    apr_bucket_brigade *pending;
    apr_bucket_brigade *temporary;
} connection_data;

static conn_rec *physical_connection(conn_rec *c)
{
    while (c && c->master) c = c->master;
    return c;
}

static void *create_server(apr_pool_t *p, server_rec *s)
{
    server_cfg *cfg = apr_pcalloc(p, sizeof(*cfg));
    (void)s;
    cfg->enabled = 0;
    return cfg;
}

static const char *set_enabled(cmd_parms *cmd, void *unused, int enabled)
{
    server_cfg *cfg = ap_get_module_config(cmd->server->module_config, &msisdn_module);
    (void)unused;
    cfg->enabled = enabled;
    return NULL;
}

static int decode_number(const unsigned char *data, size_t len, char out[13])
{
    size_t i, declared;
    out[0] = '\0';
    if (!data || len != 14) return 0;
    declared = ((size_t)data[0] << 8) | data[1];
    if (declared != 12 || data[2] != '9' || data[3] != '0' || data[4] != '5') return 0;
    for (i = 2; i < len; ++i)
        if (data[i] < '0' || data[i] > '9') return 0;
    memcpy(out, data + 2, 12);
    out[12] = '\0';
    return 1;
}

/* MSISDN_RAW_TLS_V1 */
#define FILTER_NAME "MSISDN_CLIENTHELLO_STRIP"
static apr_array_header_t *strip_hosts;

static int collect_strip_hosts(apr_pool_t *p, apr_pool_t *plog,
                               apr_pool_t *ptemp, server_rec *servers)
{
    server_rec *s;
    (void)plog; (void)ptemp;
    strip_hosts = apr_array_make(p, 4, sizeof(const char *));
    for (s = servers; s; s = s->next) {
        server_cfg *cfg = ap_get_module_config(s->module_config, &msisdn_module);
        int i;
        if (!cfg || !cfg->enabled) continue;
        if (s->server_hostname)
            *(const char **)apr_array_push(strip_hosts) = s->server_hostname;
        if (s->names) {
            const char **names = (const char **)s->names->elts;
            for (i = 0; i < s->names->nelts; ++i)
                *(const char **)apr_array_push(strip_hosts) = names[i];
        }
    }
    return OK;
}

static int allowed_host(const char *host)
{
    int i;
    const char **hosts;
    if (!strip_hosts) return 0;
    hosts = (const char **)strip_hosts->elts;
    for (i = 0; i < strip_hosts->nelts; ++i)
        if (!strcasecmp(hosts[i], host)) return 1;
    return 0;
}

#define MAX_HELLO 65536u
#define MAX_WIRE 131072u
#define MAX_RECORD 16384u
#define MAX_RECORDS 256u

static unsigned int get16(const unsigned char *p)
{ return ((unsigned int)p[0] << 8) | p[1]; }
static size_t get24(const unsigned char *p)
{ return ((size_t)p[0] << 16) | ((size_t)p[1] << 8) | p[2]; }
static void put16(unsigned char *p, size_t n)
{ p[0] = (unsigned char)(n >> 8); p[1] = (unsigned char)n; }
static void put24(unsigned char *p, size_t n)
{ p[0] = (unsigned char)(n >> 16); p[1] = (unsigned char)(n >> 8); p[2] = (unsigned char)n; }

typedef struct {
    size_t ext_len_pos;
    size_t remove_pos;
    size_t remove_len;
    char host[256];
    char number[13];
    int found;
} hello_info;

/* Validate all lengths BEFORE mutating; h begins at handshake type byte. */
static int inspect_hello(const unsigned char *h, size_t n, hello_info *info)
{
    size_t p, end, q, len, sid, suites, compression;
    int have_sni = 0;
    memset(info, 0, sizeof(*info));
    if (n < 4 + 2 + 32 + 1 || h[0] != 1 || get24(h + 1) + 4 != n)
        return 0;
    p = 4 + 2 + 32;
    sid = h[p++];
    if (sid > 32 || sid > n - p) return 0;
    p += sid;
    if (n - p < 2) return 0;
    suites = get16(h + p); p += 2;
    if (!suites || (suites & 1) || suites > n - p) return 0;
    p += suites;
    if (p == n) return 0;
    compression = h[p++];
    if (!compression || compression > n - p) return 0;
    p += compression;
    if (p == n) return 1; /* Legal old ClientHello with no extensions. */
    if (n - p < 2) return 0;
    info->ext_len_pos = p;
    len = get16(h + p); p += 2;
    if (len != n - p) return 0;
    end = n;
    while (p < end) {
        unsigned int type;
        size_t start = p;
        if (end - p < 4) return 0;
        type = get16(h + p);
        len = get16(h + p + 2); p += 4;
        if (len > end - p) return 0;
        if (type == 1000) {
            if (info->found || !decode_number(h + p, len, info->number))
                return 0;
            info->found = 1;
            info->remove_pos = start;
            info->remove_len = len + 4;
        }
        if (type == 0) {
            size_t list_end;
            if (have_sni++ || len < 2 || get16(h + p) != len - 2) return 0;
            q = p + 2; list_end = p + len;
            while (q < list_end) {
                unsigned int kind;
                size_t name_len, i;
                if (list_end - q < 3) return 0;
                kind = h[q++]; name_len = get16(h + q); q += 2;
                if (name_len > list_end - q) return 0;
                if (kind == 0) {
                    if (!name_len || name_len >= sizeof(info->host) || info->host[0])
                        return 0;
                    for (i = 0; i < name_len; ++i) {
                        unsigned char ch = h[q + i];
                        if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                              (ch >= '0' && ch <= '9') || ch == '-' || ch == '.'))
                            return 0;
                        info->host[i] = (ch >= 'A' && ch <= 'Z') ? (char)(ch + 32) : (char)ch;
                    }
                    info->host[name_len] = 0;
                }
                q += name_len;
            }
        }
        p += len;
    }
    return 1;
}

static size_t strip_hello(unsigned char *h, size_t hello_len,
                         size_t payload_len, const hello_info *info)
{
    size_t removed = info->remove_len;
    memmove(h + info->remove_pos,
            h + info->remove_pos + removed,
            payload_len - info->remove_pos - removed);
    put16(h + info->ext_len_pos, get16(h + info->ext_len_pos) - removed);
    put24(h + 1, hello_len - 4 - removed);
    return payload_len - removed;
}

static apr_status_t cleanup_state(void *data)
{
    connection_data *st = data;
    free(st->wire); st->wire = NULL;
    return APR_SUCCESS;
}

static apr_status_t append_wire(connection_data *st, const char *data, size_t n)
{
    size_t cap;
    unsigned char *next;
    if (n > MAX_WIRE - st->len) return APR_ENOSPC;
    if (st->len + n > st->cap) {
        cap = st->cap ? st->cap : 4096;
        while (cap < st->len + n) cap *= 2;
        if (cap > MAX_WIRE) cap = MAX_WIRE;
        next = realloc(st->wire, cap);
        if (!next) return APR_ENOMEM;
        st->wire = next; st->cap = cap;
    }
    memcpy(st->wire + st->len, data, n); st->len += n;
    return APR_SUCCESS;
}

static apr_status_t queue_copy(ap_filter_t *f, const unsigned char *data, size_t n)
{
    connection_data *st = f->ctx;
    unsigned char *copy;
    if (!n) return APR_SUCCESS;
    copy = malloc(n);
    if (!copy) return APR_ENOMEM;
    memcpy(copy, data, n);
    APR_BRIGADE_INSERT_TAIL(st->pending,
        apr_bucket_heap_create((const char *)copy, n, free, f->c->bucket_alloc));
    return APR_SUCCESS;
}

static apr_status_t pass_buffer(ap_filter_t *f)
{
    connection_data *st = f->ctx;
    apr_status_t rv = queue_copy(f, st->wire, st->len);
    if (rv != APR_SUCCESS) return rv;
    st->len = 0; st->passthrough = 1;
    free(st->wire); st->wire = NULL; st->cap = 0;
    return APR_SUCCESS;
}

/*
 * Assemble plaintext handshake records, not TCP packets. TCP segmentation
 * has already been handled by the socket. On unsupported input, deliver the
 * original bytes unchanged and let mod_ssl validate them.
 */
static apr_status_t prepare_hello(ap_filter_t *f)
{
    connection_data *st = f->ctx;
    unsigned char *hs;
    size_t off = 0, used = 0, hello_len = 0, records = 0, payload_len;
    hello_info info;
    apr_status_t rv = APR_SUCCESS;

    st->need = 5;
    if (st->len < 5) return APR_INCOMPLETE;
    /* TLS 1.3 compatibility CCS can precede a second ClientHello after HRR.
     * Pass this record unchanged, but keep watching for that ClientHello. */
    if (st->wire[0] == 20 && st->wire[1] == 3 && get16(st->wire + 3) == 1) {
        st->need = 6;
        if (st->len < 6) return APR_INCOMPLETE;
        if (st->wire[5] == 1) {
            rv = queue_copy(f, st->wire, 6);
            if (rv != APR_SUCCESS) return rv;
            memmove(st->wire, st->wire + 6, st->len - 6);
            st->len -= 6;
            return APR_SUCCESS;
        }
    }
    if (st->wire[0] != 22 || st->wire[1] != 3)
        return pass_buffer(f);
    hs = malloc(MAX_WIRE);
    if (!hs) return APR_ENOMEM;

    for (;;) {
        size_t record_len;
        if (records++ >= MAX_RECORDS) { rv = pass_buffer(f); goto out; }
        st->need = off + 5;
        if (st->len < st->need) { rv = APR_INCOMPLETE; goto out; }
        if (st->wire[off] != 22 || st->wire[off + 1] != 3) {
            rv = pass_buffer(f); goto out;
        }
        record_len = get16(st->wire + off + 3);
        if (!record_len || record_len > MAX_RECORD ||
            off + 5 + record_len > MAX_WIRE || used + record_len > MAX_WIRE) {
            rv = pass_buffer(f); goto out;
        }
        st->need = off + 5 + record_len;
        if (st->len < st->need) { rv = APR_INCOMPLETE; goto out; }
        memcpy(hs + used, st->wire + off + 5, record_len);
        used += record_len; off += 5 + record_len;
        if (used && hs[0] != 1) { rv = pass_buffer(f); goto out; }
        if (used >= 4) {
            hello_len = get24(hs + 1) + 4;
            if (hello_len > MAX_HELLO || hello_len < 39) {
                rv = pass_buffer(f); goto out;
            }
            if (used >= hello_len) break;
        }
    }

    if (++st->hellos > 2 || !inspect_hello(hs, hello_len, &info)) {
        ap_log_cerror(APLOG_MARK, APLOG_WARNING, 0, f->c,
            "mod_msisdn: invalid/unsupported ClientHello; passing original bytes");
        rv = pass_buffer(f); goto out;
    }
    if (info.found && allowed_host(info.host)) {
        size_t pos = 0, written = 0, output_len;
        unsigned char *output;
        if (st->number[0] && (strcmp(st->host, info.host) || strcmp(st->number, info.number))) {
            ap_log_cerror(APLOG_MARK, APLOG_ERR, 0, f->c,
                "mod_msisdn: inconsistent identity between ClientHello messages");
            rv = APR_EGENERAL; goto out;
        }
        payload_len = strip_hello(hs, hello_len, used, &info);
        output_len = payload_len + 5 * ((payload_len + MAX_RECORD - 1) / MAX_RECORD);
        output = malloc(output_len);
        if (!output) { rv = APR_ENOMEM; goto out; }
        while (pos < payload_len) {
            size_t chunk = payload_len - pos;
            if (chunk > MAX_RECORD) chunk = MAX_RECORD;
            output[written] = 22;
            output[written + 1] = st->wire[1];
            output[written + 2] = st->wire[2];
            put16(output + written + 3, chunk);
            memcpy(output + written + 5, hs + pos, chunk);
            pos += chunk; written += chunk + 5;
        }
        APR_BRIGADE_INSERT_TAIL(st->pending,
            apr_bucket_heap_create((const char *)output, written, free, f->c->bucket_alloc));
        memcpy(st->host, info.host, sizeof(st->host));
        memcpy(st->number, info.number, sizeof(st->number));
        ap_log_cerror(APLOG_MARK, APLOG_WARNING, 0, f->c,
            "mod_msisdn: STRIP host=%s removed=%lu decoded=1 hello=%lu->%lu",
            st->host, (unsigned long)info.remove_len,
            (unsigned long)hello_len, (unsigned long)(hello_len - info.remove_len));
    }
    else {
        rv = queue_copy(f, st->wire, off);
        if (rv != APR_SUCCESS) goto out;
    }
    memmove(st->wire, st->wire + off, st->len - off);
    st->len -= off;
out:
    free(hs);
    return rv;
}

static apr_status_t emit_pending(ap_filter_t *f, apr_bucket_brigade *bb,
                                ap_input_mode_t mode, apr_off_t requested)
{
    connection_data *st = f->ctx;
    apr_bucket *after, *b;
    apr_status_t rv;
    apr_off_t limit = requested > 0 ? requested : 8192;
    if (mode == AP_MODE_EXHAUSTIVE) limit = MAX_WIRE;
    if (mode == AP_MODE_GETLINE) {
        apr_off_t total = 0;
        for (b = APR_BRIGADE_FIRST(st->pending);
             b != APR_BRIGADE_SENTINEL(st->pending); b = APR_BUCKET_NEXT(b)) {
            const char *data, *newline;
            apr_size_t n;
            if (APR_BUCKET_IS_METADATA(b)) continue;
            rv = apr_bucket_read(b, &data, &n, APR_BLOCK_READ);
            if (rv != APR_SUCCESS) return rv;
            if ((apr_off_t)n > limit - total) n = (apr_size_t)(limit - total);
            newline = memchr(data, '\n', n);
            if (newline) { total += newline - data + 1; break; }
            total += n;
            if (total >= limit) break;
        }
        if (total) limit = total;
    }
    rv = apr_brigade_partition(st->pending, limit, &after);
    if (rv != APR_SUCCESS && rv != APR_INCOMPLETE) return rv;
    if (rv == APR_INCOMPLETE) after = APR_BRIGADE_SENTINEL(st->pending);
    b = APR_BRIGADE_FIRST(st->pending);
    while (b != after) {
        apr_bucket *next = APR_BUCKET_NEXT(b), *copy;
        if (mode == AP_MODE_SPECULATIVE) {
            rv = apr_bucket_copy(b, &copy);
            if (rv != APR_SUCCESS) return rv;
            APR_BRIGADE_INSERT_TAIL(bb, copy);
        }
        else {
            APR_BUCKET_REMOVE(b);
            APR_BRIGADE_INSERT_TAIL(bb, b);
        }
        b = next;
    }
    return APR_SUCCESS;
}

static apr_status_t input_filter(ap_filter_t *f, apr_bucket_brigade *bb,
                                 ap_input_mode_t mode, apr_read_type_e block,
                                 apr_off_t requested)
{
    connection_data *st = f->ctx;
    apr_status_t rv;
    if (mode == AP_MODE_INIT)
        return ap_get_brigade(f->next, bb, mode, block, requested);
    if (mode != AP_MODE_READBYTES && mode != AP_MODE_SPECULATIVE &&
        mode != AP_MODE_GETLINE && mode != AP_MODE_EXHAUSTIVE)
        return APR_ENOTIMPL;

    while (APR_BRIGADE_EMPTY(st->pending)) {
        apr_bucket *b;
        size_t received = 0;
        if (st->passthrough) {
            ap_filter_t *next = f->next;
            ap_remove_input_filter(f);
            return ap_get_brigade(next, bb, mode, block, requested);
        }
        rv = prepare_hello(f);
        if (rv != APR_SUCCESS && rv != APR_INCOMPLETE) return rv;
        if (!APR_BRIGADE_EMPTY(st->pending)) break;
        if (st->passthrough) continue;
        if (st->eof) {
            rv = pass_buffer(f);
            if (rv != APR_SUCCESS) return rv;
            APR_BRIGADE_INSERT_TAIL(st->pending, apr_bucket_eos_create(f->c->bucket_alloc));
            break;
        }
        if (APR_BRIGADE_EMPTY(st->temporary)) {
            rv = ap_get_brigade(f->next, st->temporary, AP_MODE_READBYTES, block,
                               (apr_off_t)(st->need - st->len));
            if (rv != APR_SUCCESS && !APR_STATUS_IS_EOF(rv) && !APR_STATUS_IS_EAGAIN(rv))
                return rv;
            if (APR_STATUS_IS_EOF(rv)) st->eof = 1;
        }
        while ((b = APR_BRIGADE_FIRST(st->temporary)) != APR_BRIGADE_SENTINEL(st->temporary)) {
            const char *data;
            apr_size_t n;
            apr_status_t read_rv;
            if (APR_BUCKET_IS_EOS(b)) { st->eof = 1; apr_bucket_delete(b); continue; }
            if (APR_BUCKET_IS_METADATA(b)) { apr_bucket_delete(b); continue; }
            read_rv = apr_bucket_read(b, &data, &n, block);
            if (read_rv != APR_SUCCESS) return read_rv;
            read_rv = append_wire(st, data, n);
            if (read_rv != APR_SUCCESS) return read_rv;
            received += n;
            apr_bucket_delete(b);
        }
        if (!received && !st->eof) return APR_EAGAIN;
    }
    return emit_pending(f, bb, mode, requested);
}

static int pre_connection(conn_rec *c, void *socket)
{
    connection_data *st;
    (void)socket;
    if (c->master || c->outgoing || !c->local_addr || c->local_addr->port != 443)
        return DECLINED;
    if (!strip_hosts || !strip_hosts->nelts) return DECLINED;
    st = apr_pcalloc(c->pool, sizeof(*st));
    st->pending = apr_brigade_create(c->pool, c->bucket_alloc);
    st->temporary = apr_brigade_create(c->pool, c->bucket_alloc);
    apr_pool_cleanup_register(c->pool, st, cleanup_state, apr_pool_cleanup_null);
    ap_set_module_config(c->conn_config, &msisdn_module, st);
    ap_add_input_filter(FILTER_NAME, st, NULL, c);
    return DECLINED;
}


static int inject_header(request_rec *r)
{
    conn_rec *c = physical_connection(r->connection);
    connection_data *state = NULL;
    server_cfg *cfg = ap_get_module_config(r->server->module_config, &msisdn_module);
    int enabled = cfg && cfg->enabled;
    int present;
    apr_table_set(r->headers_in, "X-RIFAT", "EROGLU");
    if (!enabled) return DECLINED;
    apr_table_unset(r->headers_in, "X-GSM-NUMBER");
    if (c) state = ap_get_module_config(c->conn_config, &msisdn_module);
    present = state && state->number[0] && r->hostname && !strcasecmp(state->host, r->hostname);
    if (present) apr_table_set(r->headers_in, "X-GSM-NUMBER", state->number);
    ap_log_rerror(APLOG_MARK, APLOG_WARNING, 0, r,
        "mod_msisdn: HTTP conn=%lu client=%s:%u host=%s state=%s number_present=%d",
        c ? (unsigned long)c->id : 0UL,
        c && c->client_ip ? c->client_ip : "-",
        c && c->client_addr ? (unsigned int)c->client_addr->port : 0U,
        r->hostname ? r->hostname : "-", state ? "yes" : "no", present);
    return DECLINED;
}

static const command_rec commands[] = {
    AP_INIT_FLAG("MSISDNForwarding", set_enabled, NULL, RSRC_CONF,
                 "Strip injected TLS extension 1000 and forward MSISDN as X-GSM-NUMBER (default Off)"),
    { NULL }
};

static void register_hooks(apr_pool_t *p)
{
    static const char * const after_headers[] = { "mod_headers.c", NULL };
    (void)p;
    ap_register_input_filter(FILTER_NAME, input_filter, NULL, AP_FTYPE_CONNECTION + 7);
    ap_hook_post_config(collect_strip_hosts, NULL, NULL, APR_HOOK_MIDDLE);
    ap_hook_pre_connection(pre_connection, NULL, NULL, APR_HOOK_FIRST);
    ap_hook_fixups(inject_header, after_headers, NULL, APR_HOOK_LAST);
}

module AP_MODULE_DECLARE_DATA msisdn_module = {
    STANDARD20_MODULE_STUFF,
    NULL, NULL, create_server, NULL,
    commands, register_hooks, 0
};
