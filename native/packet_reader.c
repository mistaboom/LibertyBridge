/* Bounded TPACKET_V3 block reader for CPython's stable ABI.
 * The socket owner supplies retired, read-only blocks. This module owns no
 * sockets or persistent state. Python remains the only IP decoder and the
 * only classifier. Every egress frame goes through the visitor.
 */
#define Py_LIMITED_API 0x030B0000
#define PY_SSIZE_T_CLEAN
#include <Python.h>
#include <linux/if_packet.h>
#include <stdint.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

enum { BLOCK_BYTES = 128 * 1024, MIN_RECORD = 68, MAX_RINGS = 2 };
/* Ethernet + maximum IPv4 and TCP headers fit in 134 bytes. */
enum { LAN_PREFIX = 160 };
enum { CACHE_BITS = 4, CACHE_SLOTS = 1 << CACHE_BITS };

typedef struct {
    const unsigned char *data;
    uint32_t size, wire, seconds, nanos, ordinal;
    int16_t tag;  /* -1 or a 12-bit VLAN ID */
    uint8_t kind, ring;
} Frame;

typedef struct {
    const Frame *last;
    PyObject *decoded;
} Cache;

typedef struct {
    Cache slots[2][CACHE_SLOTS];
} PortCache;

static uint32_t u32(const unsigned char *p) {
    uint32_t n;
    memcpy(&n, p, sizeof(n));
    return n;
}

static uint16_t u16(const unsigned char *p) {
    uint16_t n;
    memcpy(&n, p, sizeof(n));
    return n;
}

/* Native-endian descriptor fields can be unaligned. Check every offset
 * against the block boundary before forming the next pointer. */
static uint32_t collect(const unsigned char *buf, uint32_t size, int ring,
                        int outgoing_only, int lan_headers, Frame *frames, uint32_t *used) {
    uint32_t count = u32(buf + 12), cursor = u32(buf + 16), end = u32(buf + 20);
    uint32_t missed = 0;
    if (!(u32(buf + 8) & TP_STATUS_USER)) return 0;
    if (end > size) return count;
    for (uint32_t i = 0; i < count; i++) {
        if (cursor > end || end - cursor < MIN_RECORD) return missed + count - i;
        const unsigned char *rec = buf + cursor;
        uint32_t step = u32(rec), nanos = u32(rec + 8), snap = u32(rec + 12);
        uint32_t header = u16(rec + 24);
        uint32_t wire = u32(rec + 16);
        int kind = rec[58];  /* sockaddr_ll.sll_pkttype */
        if (header < MIN_RECORD || header > end - cursor ||
            snap > end - cursor - header || nanos >= 1000000000) {
            missed++;
        } else if (snap != wire &&
                   !(lan_headers && !outgoing_only && snap == LAN_PREFIX && wire > snap &&
                     (kind == PACKET_HOST || kind == PACKET_OTHERHOST) &&
                     rec[header + 12] == 8 && rec[header + 13] == 0)) {
            /* Only the configured IPv4 ingress prefix is intentional. */
            missed++;
        } else if (!outgoing_only || kind == PACKET_OUTGOING) {
            int tag = (u32(rec + 20) & TP_STATUS_VLAN_VALID) ? (int)(u32(rec + 32) & 4095) : -1;
            frames[*used] = (Frame){rec + header, snap, wire, u32(rec + 4), nanos, *used,
                                     (int16_t)tag, (uint8_t)kind, (uint8_t)ring};
            (*used)++;
        }
        if (step < MIN_RECORD || step > end - cursor) return missed + count - i - 1;
        cursor += step;
    }
    return missed;
}

static int by_time(const void *a, const void *b) {
    const Frame *x = a, *y = b;
    if (x->seconds != y->seconds) return x->seconds < y->seconds ? -1 : 1;
    if (x->nanos != y->nanos) return x->nanos < y->nanos ? -1 : 1;
    return (int)x->ordinal - (int)y->ordinal;
}

/* Return the start of the second sorted run. If either ring has a timestamp
 * inversion, fall back to a full sort and leave a single run to visit. */
static uint32_t merge_boundary(Frame *frames, uint32_t used, uint32_t split) {
    for (uint32_t i = 1; i < used; i++) {
        if (i != split && by_time(&frames[i - 1], &frames[i]) > 0) {
            qsort(frames, used, sizeof(Frame), by_time);
            return used;
        }
    }
    return split;
}

/* Interleaved clients can share a ring. Pick one bounded slot by address,
 * size and VLAN, then verify the whole fixed envelope except IPv4 ID and
 * checksum. A collision only costs another Python decode. Transport headers,
 * payloads and labels are never reused. */
static Cache *envelope_slot(PortCache *port, const Frame *f, PyObject **prior) {
    *prior = Py_None;
    if (f->size < 34) return NULL;
    const unsigned char *y = f->data;
    size_t ip = 14;
    if ((y[12] == 0x81 && y[13] == 0) || (y[12] == 0x88 && y[13] == 0xa8)) {
        if (f->size < 38) return NULL;
        ip = 18;
    }
    int ipv4 = y[ip-2] == 8 && y[ip-1] == 0 && y[ip] == 0x45;
    uint32_t pair;
    if (ipv4) {
        pair = u32(y + ip + 12) ^ u32(y + ip + 16);
    } else {
        /* Only direct TCP and UDP. Extension chains and ICMPv6 neighbor
         * detection can depend on bytes beyond the fixed header. */
        if (y[ip-2] != 0x86 || y[ip-1] != 0xdd || f->size < ip + 40 || y[ip] >> 4 != 6 ||
            (y[ip + 6] != 6 && y[ip + 6] != 17)) return NULL;
        pair = u32(y + ip + 20) ^ u32(y + ip + 36);
    }
    uint32_t tag = ip == 18 ? u16(y + 14) : (uint32_t)(f->tag + 1);
    uint32_t key = pair ^ f->wire ^ (tag << 16);
    /* Mix the address bits even for clients assigned to the same fanout queue. */
    unsigned index = (key * 2654435761u) >> (32 - CACHE_BITS);
    Cache *slot = &port->slots[f->kind == PACKET_OUTGOING][index];
    const Frame *a = slot->last;
    if (a && a->tag == f->tag && a->kind == f->kind &&
        a->size == f->size && a->wire == f->wire) {
        const unsigned char *x = a->data;
        if (!ipv4) {
            if (memcmp(x, y, ip + 40) == 0) *prior = slot->decoded;
        } else if (memcmp(x, y, ip + 4) == 0 && memcmp(x + ip + 6, y + ip + 6, 4) == 0 &&
                   memcmp(x + ip + 12, y + ip + 12, 8) == 0) {
            *prior = slot->decoded;
        }
    }
    return slot;
}

static void clear_cache(PortCache *cache, Py_ssize_t count) {
    for (Py_ssize_t i = 0; i < count; i++)
        for (int direction = 0; direction < 2; direction++)
            for (int j = 0; j < CACHE_SLOTS; j++) {
                Cache *slot = &cache[i].slots[direction][j];
                slot->last = NULL;
                Py_CLEAR(slot->decoded);
            }
}

/* Slice the exporter itself. A view made from a bare pointer could let
 * a traceback outlive its mapping. Neither the packet nor block is copied. */
static int deliver(PyObject *visit, PyObject *name, PyObject *block, const Py_buffer *view,
                   const Frame *f, PortCache *port, PyObject *seconds) {
    PyObject *prior;
    Cache *slot = envelope_slot(port, f, &prior);
    /* True means Python already handled this non-portal LAN attachment.
     * No egress or portal observation may be coalesced. */
    if (prior == Py_True && f->kind != PACKET_OUTGOING) return 0;
    Py_ssize_t start = f->data - (const unsigned char *)view->buf;
    PyObject *frame = PySequence_GetSlice(block, start, start + f->size);
    if (!frame) return -1;
    PyObject *kind = PyLong_FromLong(f->kind);
    PyObject *tag = f->tag < 0 ? Py_NewRef(Py_None) : PyLong_FromLong(f->tag);
    PyObject *nanos = PyLong_FromUnsignedLong(f->nanos);
    PyObject *result = NULL;
    if (kind && tag && nanos) {
        if (f->wire == f->size) {
            result = PyObject_CallFunctionObjArgs(visit, name, kind, frame, tag,
                                                  seconds, nanos, prior, NULL);
        } else {
            PyObject *wire = PyLong_FromUnsignedLong(f->wire);
            if (wire) {
                result = PyObject_CallFunctionObjArgs(visit, name, kind, frame, tag,
                                                      seconds, nanos, prior, wire, NULL);
                Py_DECREF(wire);
            }
        }
    }
    /* Normally the local reference is the last one. Invalidate a retained
     * view (including in an exception traceback) before Linux gets the block. */
    if (PyMemoryView_Check(frame) && Py_REFCNT(frame) > 1) {
        PyObject *type = NULL, *value = NULL, *tb = NULL;
        if (!result) PyErr_Fetch(&type, &value, &tb);
        PyObject *released = PyObject_CallMethod(frame, "release", NULL);
        if (!result) PyErr_Restore(type, value, tb);
        else if (!released) Py_CLEAR(result);
        Py_XDECREF(released);
    }
    Py_DECREF(frame);
    Py_XDECREF(kind);
    Py_XDECREF(tag);
    Py_XDECREF(nanos);
    if (!result) return -1;
    if (slot) {
        Py_XDECREF(slot->decoded);
        slot->decoded = result;
        slot->last = f;
    } else {
        Py_DECREF(result);
    }
    return 0;
}

static PyObject *scan_views(PyObject *self, PyObject *args) {
    (void)self;
    PyObject *blocks, *visit;
    if (!PyArg_ParseTuple(args, "O!O:scan_views", &PyTuple_Type, &blocks, &visit)) return NULL;
    Py_ssize_t n = PyTuple_Size(blocks);
    if (n < 1 || n > MAX_RINGS || !PyCallable_Check(visit)) {
        PyErr_SetString(PyExc_ValueError, "Expected one or two blocks and a visitor");
        return NULL;
    }
    Py_buffer views[MAX_RINGS] = {0};
    PyObject *names[MAX_RINGS], *sources[MAX_RINGS], *result = NULL;
    int egress[MAX_RINGS], lan_headers[MAX_RINGS] = {0};
    uint32_t capacity = 0;
    Frame *frames = NULL;
    for (Py_ssize_t i = 0; i < n; i++) {
        PyObject *row = PyTuple_GetItem(blocks, i);
        if (!PyTuple_Check(row)) {
            PyErr_SetString(PyExc_TypeError, "Expected a ring record");
            goto cleanup;
        }
        if (!PyArg_ParseTuple(row, "OpO|p:block", &names[i], &egress[i],
                              &sources[i], &lan_headers[i]))
            goto cleanup;
        if (!PyMemoryView_Check(sources[i]) && !PyBytes_CheckExact(sources[i])) {
            PyErr_SetString(PyExc_TypeError, "Expected bytes or a read-only view");
            goto cleanup;
        }
        Py_buffer *view = &views[i];
        if (PyObject_GetBuffer(sources[i], view, PyBUF_CONTIG_RO | PyBUF_FORMAT) < 0)
            goto cleanup;
        if (!view->readonly || view->ndim != 1 || view->itemsize != 1 ||
            !view->format || strcmp(view->format, "B") || view->len < 24 || view->len > BLOCK_BYTES) {
            PyErr_SetString(PyExc_ValueError, "Invalid packet block");
            goto cleanup;
        }
        /* Every accepted frame requires at least MIN_RECORD bytes. */
        capacity += (uint32_t)view->len / MIN_RECORD + 1;
    }
    frames = PyMem_Malloc(sizeof(Frame) * capacity);
    if (!frames) {
        PyErr_NoMemory();
        goto cleanup;
    }
    uint32_t used = 0;
    uint64_t lost = 0;
    /* Order reads after the owner's status check on weakly ordered CPUs. */
    atomic_thread_fence(memory_order_acquire);
    lost += collect(views[0].buf, (uint32_t)views[0].len, 0, egress[0], lan_headers[0], frames, &used);
    uint32_t split = used;
    if (n == 2) {
        lost += collect(views[1].buf, (uint32_t)views[1].len, 1, egress[1], lan_headers[1], frames, &used);
        split = merge_boundary(frames, used, split);
    }
    PortCache cache[MAX_RINGS] = {0};
    int failed = 0;
    uint32_t left = 0, right = split, previous = 0;
    PyObject *seconds = NULL;
    for (uint32_t i = 0; i < used; i++) {
        /* Merge in place by visiting the earlier head. Equal timestamps
         * retain input order. A single ring keeps capture order verbatim. */
        const Frame *f;
        if (right == used || (left < split && by_time(&frames[left], &frames[right]) < 0))
            f = &frames[left++];
        else
            f = &frames[right++];
        /* Reuse the immutable seconds value, preserving minute transitions
         * in delivery order even when capture timestamps go backwards. */
        if (!seconds || previous != f->seconds) {
            if (i && previous / 60 != f->seconds / 60) clear_cache(cache, n);
            Py_XDECREF(seconds);
            seconds = PyLong_FromUnsignedLong(f->seconds);
            if (!seconds) {
                failed = 1;
                break;
            }
            previous = f->seconds;
        }
        if (deliver(visit, names[f->ring], sources[f->ring], &views[f->ring], f,
                    &cache[f->ring], seconds) < 0) {
            failed = 1;
            break;
        }
    }
    Py_XDECREF(seconds);
    clear_cache(cache, n);
    if (!failed) result = PyLong_FromUnsignedLongLong(lost);
cleanup:
    PyMem_Free(frames);
    for (Py_ssize_t i = 0; i < n; i++) {
        if (views[i].obj) PyBuffer_Release(&views[i]);
    }
    atomic_thread_fence(memory_order_release);
    return result;
}

static PyMethodDef methods[] = {
    {"scan_views", scan_views, METH_VARARGS, "Visit retired packet blocks in capture order."},
    {NULL, NULL, 0, NULL}
};

static struct PyModuleDef module = {
    PyModuleDef_HEAD_INIT, "_packet_reader", NULL, -1, methods, NULL, NULL, NULL, NULL
};

PyMODINIT_FUNC PyInit__packet_reader(void) {
    PyObject *reader = PyModule_Create(&module);
    if (reader && PyModule_AddIntConstant(reader, "LAN_PREFIX", LAN_PREFIX) < 0) {
        Py_DECREF(reader);
        return NULL;
    }
    return reader;
}
