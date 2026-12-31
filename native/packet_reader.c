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

typedef struct {
    const unsigned char *data;
    uint32_t size, seconds, nanos, ordinal;
    int tag, kind, ring;
} Frame;

typedef struct {
    const Frame *last;
    PyObject *decoded;
} Cache;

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
                        int outgoing_only, Frame *frames, uint32_t *used) {
    uint32_t count = u32(buf + 12), cursor = u32(buf + 16), end = u32(buf + 20);
    uint32_t missed = 0;
    if (!(u32(buf + 8) & TP_STATUS_USER)) return 0;
    if (end > size) return count;
    for (uint32_t i = 0; i < count; i++) {
        if (cursor > end || end - cursor < MIN_RECORD) return missed + count - i;
        const unsigned char *rec = buf + cursor;
        uint32_t step = u32(rec), nanos = u32(rec + 8), snap = u32(rec + 12);
        uint32_t header = u16(rec + 24);
        int kind = rec[58];  /* sockaddr_ll.sll_pkttype */
        if (header < MIN_RECORD || header > end - cursor ||
            snap > end - cursor - header || snap != u32(rec + 16) || nanos >= 1000000000) {
            missed++;
        } else if (!outgoing_only || kind == PACKET_OUTGOING) {
            int tag = (u32(rec + 20) & TP_STATUS_VLAN_VALID) ? (int)(u32(rec + 32) & 4095) : -1;
            frames[*used] = (Frame){rec + header, snap, u32(rec + 4), nanos, *used, tag, kind, ring};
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

/* Reuse only successful fixed IPv4 envelope decodes. ID and checksum
 * do not change it. Transport headers, payload and labels are never cached. */
static int same_envelope(const Frame *a, const Frame *b) {
    if (!a || a->tag != b->tag || a->kind != b->kind || a->size != b->size ||
        a->seconds / 60 != b->seconds / 60 || b->size < 34) return 0;
    const unsigned char *x = a->data, *y = b->data;
    size_t ip = 14;
    if ((y[12] == 0x81 && y[13] == 0) || (y[12] == 0x88 && y[13] == 0xa8)) {
        if (b->size < 38) return 0;
        ip = 18;
    }
    return y[ip-2] == 8 && y[ip-1] == 0 && y[ip] == 0x45 &&
           memcmp(x, y, ip + 4) == 0 && memcmp(x + ip + 6, y + ip + 6, 4) == 0 &&
           memcmp(x + ip + 12, y + ip + 12, 8) == 0;
}

/* Slice the exporter itself. A view made from a bare pointer could let
 * a traceback outlive its mapping. Neither the packet nor block is copied. */
static int deliver(PyObject *visit, PyObject *name, PyObject *block, const Py_buffer *view,
                   const Frame *f, Cache *cache) {
    PyObject *prior = same_envelope(cache->last, f) ? cache->decoded : Py_None;
    /* True means Python already handled this non-portal LAN attachment.
     * No egress or portal observation may be coalesced. */
    if (prior == Py_True && f->kind != PACKET_OUTGOING) return 0;
    Py_ssize_t start = f->data - (const unsigned char *)view->buf;
    PyObject *frame = PySequence_GetSlice(block, start, start + f->size);
    if (!frame) return -1;
    PyObject *kind = PyLong_FromLong(f->kind);
    PyObject *tag = f->tag < 0 ? Py_NewRef(Py_None) : PyLong_FromLong(f->tag);
    PyObject *seconds = PyLong_FromUnsignedLong(f->seconds);
    PyObject *nanos = PyLong_FromUnsignedLong(f->nanos);
    PyObject *result = NULL;
    if (frame && kind && tag && seconds && nanos) {
        result = PyObject_CallFunctionObjArgs(visit, name, kind, frame, tag,
                                              seconds, nanos, prior, NULL);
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
    Py_XDECREF(seconds);
    Py_XDECREF(nanos);
    if (!result) return -1;
    Py_XDECREF(cache->decoded);
    cache->decoded = result;
    cache->last = f;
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
    int egress[MAX_RINGS];
    uint32_t capacity = 0;
    Frame *frames = NULL;
    for (Py_ssize_t i = 0; i < n; i++) {
        PyObject *row = PyTuple_GetItem(blocks, i);
        if (!PyTuple_Check(row)) {
            PyErr_SetString(PyExc_TypeError, "Expected a ring record");
            goto cleanup;
        }
        if (!PyArg_ParseTuple(row, "OpO:block", &names[i], &egress[i], &sources[i]))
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
    for (int i = 0; i < n; i++) {
        lost += collect(views[i].buf, (uint32_t)views[i].len, i, egress[i], frames, &used);
    }
    if (n > 1 && used > 1) qsort(frames, used, sizeof(Frame), by_time);
    Cache cache[MAX_RINGS][2] = {0};
    int failed = 0;
    for (uint32_t i = 0; i < used; i++) {
        const Frame *f = frames + i;
        Cache *slot = &cache[f->ring][f->kind == PACKET_OUTGOING];
        if (deliver(visit, names[f->ring], sources[f->ring], &views[f->ring], f, slot) < 0) {
            failed = 1;
            break;
        }
    }
    for (int i = 0; i < n; i++) {
        Py_XDECREF(cache[i][0].decoded);
        Py_XDECREF(cache[i][1].decoded);
    }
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
    return PyModule_Create(&module);
}
