"""
CIP EPATH parsing helpers for adapter (target) mode.

These are the inverse of :meth:`ethernetip.ethernetip.EtherNetIPSocket.mkReqPath`:
they decode the request paths and Forward Open connection paths that arrive
from a scanner. Both functions are pure (no sockets, no state) so they can be
unit-tested in isolation.
"""

import struct

# CIP EPATH logical segment leader bytes.
_SEG_CLASS_8       = 0x20
_SEG_CLASS_16      = 0x21
_SEG_INSTANCE_8    = 0x24
_SEG_INSTANCE_16   = 0x25
_SEG_ATTRIBUTE_8   = 0x30
_SEG_ATTRIBUTE_16  = 0x31
_SEG_CONN_POINT_8  = 0x2C
_SEG_CONN_POINT_16 = 0x2D
_SEG_KEY           = 0x34
_SEG_DATA_SIMPLE   = 0x80


def parseReqPath(data):
    """
    Parse a CIP request (the bytes after the service code).

    The layout is ``[path_size_words][EPATH][request_data]`` -- the inverse of
    :meth:`EtherNetIPSocket.mkReqPath`. Connection-point segments (``0x2C``) are
    treated as instance addresses (used for Assembly access).

    Args:
        data (bytes): CIP request body following the service byte.

    Returns:
        tuple: ``(class_id, instance, attribute, request_data)``. Any unresolved
        field is ``None``; ``request_data`` is the trailing bytes after the path.
    """
    if not data:
        return (None, None, None, b'')
    path_words = data[0]
    epath = data[1:1 + path_words * 2]
    remaining = data[1 + path_words * 2:]
    clas = inst = attr = None
    i = 0
    while i < len(epath):
        seg = epath[i]
        if seg in (_SEG_CLASS_8, _SEG_INSTANCE_8, _SEG_ATTRIBUTE_8, _SEG_CONN_POINT_8):
            value = epath[i + 1]
            step = 2
        elif seg in (_SEG_CLASS_16, _SEG_INSTANCE_16, _SEG_ATTRIBUTE_16, _SEG_CONN_POINT_16):
            value = struct.unpack_from("<H", epath, i + 2)[0]
            step = 4
        else:
            break
        if seg in (_SEG_CLASS_8, _SEG_CLASS_16):
            clas = value
        elif seg in (_SEG_ATTRIBUTE_8, _SEG_ATTRIBUTE_16):
            attr = value
        else:
            inst = value
        i += step
    return (clas, inst, attr, remaining)


def parseConnectionPath(path):
    """
    Parse a Forward Open connection path.

    Extracts the optional electronic-key segment, the connection class, and the
    logical connection points (instances) in the order they appear. By the
    convention this library uses (see ``sendFwdOpenReq``) the points are
    ``[config, O->T, T->O]`` (config may be omitted).

    Args:
        path (bytes): The connection path (``plen`` words) from a Forward Open.

    Returns:
        tuple: ``(key, path_class, points)`` where ``key`` is ``None`` or a dict
        with ``vendor/device_type/product_code/major/minor``, ``path_class`` is
        the connection class id, and ``points`` is a list of instance numbers.
    """
    key = None
    path_class = None
    points = []
    i = 0
    while i < len(path):
        seg = path[i]
        if seg == _SEG_KEY:
            # 0x34, format (0x04), vendor(H), devtype(H), prodcode(H), maj(B), min(B)
            vendor, devtype, prodcode = struct.unpack_from("<HHH", path, i + 2)
            key = {
                "vendor": vendor,
                "device_type": devtype,
                "product_code": prodcode,
                "major": path[i + 8] & 0x7F,
                "minor": path[i + 9],
                "compat": bool(path[i + 8] & 0x80),
            }
            i += 10
        elif seg == _SEG_CLASS_8:
            path_class = path[i + 1]
            i += 2
        elif seg == _SEG_CLASS_16:
            path_class = struct.unpack_from("<H", path, i + 2)[0]
            i += 4
        elif seg in (_SEG_INSTANCE_8, _SEG_CONN_POINT_8):
            points.append(path[i + 1])
            i += 2
        elif seg in (_SEG_INSTANCE_16, _SEG_CONN_POINT_16):
            points.append(struct.unpack_from("<H", path, i + 2)[0])
            i += 4
        elif seg == _SEG_DATA_SIMPLE:
            wlen = path[i + 1]
            i += 2 + wlen * 2
        else:
            i += 2
    return (key, path_class, points)
