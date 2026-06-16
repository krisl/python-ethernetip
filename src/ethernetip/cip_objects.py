"""
Minimal CIP object model for adapter (target) mode.

This module provides a small, hybrid object model used by
:class:`ethernetip.adapter.EtherNetIPAdapter`. Assembly I/O data is handled
with plain byte buffers/callbacks on the adapter side; everything else (the
explicit attributes a scanner reads during connection setup) is served by the
light-weight :class:`CIPObject` base defined here, plus the pre-built
:class:`IdentityObject` so a bare adapter answers Identity / ListIdentity out of
the box.

Attribute values are stored as ``bytes`` already encoded in their CIP wire
representation. Service handlers return ``(status, data)`` tuples where
``status`` is a ``CIP_ROUTER_ERROR_*`` code, keeping the adapter dispatcher
generic.
"""

import struct

from .ethernetip import (
    CIP_OBJ_IDENTITY,
    CIP_ROUTER_ERROR_SUCCESS,
    CIP_ROUTER_ERROR_ATTR_NOT_SETTABLE,
    CIP_ROUTER_ERROR_ATTR_NOT_SUPPORTED,
    CIP_ROUTER_ERROR_OBJ_DOES_NOT_EXIST,
)


class CIPObject(object):
    """
    Base class for a served CIP object.

    Stores instances as ``{instance_number: {attribute_id: bytes}}`` and serves
    Get/Set Attribute Single and Get Attribute All. Attribute values are the
    already-encoded CIP wire bytes.

    Args:
        class_id (int): CIP class id (e.g. ``CIP_OBJ_IDENTITY``).

    Attributes:
        class_id (int): CIP class id.
        instances (dict): ``{inst: {attr: bytes}}`` attribute storage.
        settable (dict): ``{inst: set(attr)}`` attribute ids allowed in Set.
    """

    def __init__(self, class_id):
        self.class_id = class_id
        self.instances = {}
        self.settable = {}

    def setAttr(self, inst, attr, data, settable=False):
        """Define/replace an attribute value (encoded bytes) on an instance."""
        self.instances.setdefault(inst, {})[attr] = bytes(data)
        if settable:
            self.settable.setdefault(inst, set()).add(attr)
        return self

    def getAttrSingle(self, inst, attr):
        """
        Get a single attribute.

        Returns:
            tuple[int, bytes]: ``(status, data)``
        """
        if inst not in self.instances:
            return (CIP_ROUTER_ERROR_OBJ_DOES_NOT_EXIST, b'')
        if attr not in self.instances[inst]:
            return (CIP_ROUTER_ERROR_ATTR_NOT_SUPPORTED, b'')
        return (CIP_ROUTER_ERROR_SUCCESS, self.instances[inst][attr])

    def setAttrSingle(self, inst, attr, data):
        """
        Set a single attribute.

        Returns:
            tuple[int, bytes]: ``(status, data)`` (data empty on success)
        """
        if inst not in self.instances:
            return (CIP_ROUTER_ERROR_OBJ_DOES_NOT_EXIST, b'')
        if attr not in self.instances[inst]:
            return (CIP_ROUTER_ERROR_ATTR_NOT_SUPPORTED, b'')
        if attr not in self.settable.get(inst, set()):
            return (CIP_ROUTER_ERROR_ATTR_NOT_SETTABLE, b'')
        self.instances[inst][attr] = bytes(data)
        return (CIP_ROUTER_ERROR_SUCCESS, b'')

    def getAttrAll(self, inst):
        """
        Get all attributes of an instance, concatenated in ascending id order.

        Returns:
            tuple[int, bytes]: ``(status, data)``
        """
        if inst not in self.instances:
            return (CIP_ROUTER_ERROR_OBJ_DOES_NOT_EXIST, b'')
        data = b''
        for attr in sorted(self.instances[inst]):
            data += self.instances[inst][attr]
        return (CIP_ROUTER_ERROR_SUCCESS, data)


class IdentityObject(CIPObject):
    """
    CIP Identity object (class 0x01), instance 1.

    Carries the mandatory attributes 1-7. Sensible defaults are provided so a
    freshly created adapter is discoverable by real scanners. Also produces the
    body of a ListIdentity reply via :meth:`listIdentityReplyData`.

    Args:
        vendor_id (int): Vendor ID (attr 1).
        device_type (int): Device type (attr 2).
        product_code (int): Product code (attr 3).
        revision_major (int): Major revision (attr 4).
        revision_minor (int): Minor revision (attr 4).
        status (int): Device status word (attr 5).
        serial_number (int): Serial number (attr 6).
        product_name (str): Product name (attr 7, short string).
        state (int): Device state (used in ListIdentity reply).
    """

    # device states (see ListIdentifyReply in ethernetip.py)
    STATE_OPERATIONAL = 0x03

    def __init__(self, vendor_id=0, device_type=0, product_code=0,
                 revision_major=1, revision_minor=1, status=0,
                 serial_number=0, product_name="python-ethernetip",
                 state=STATE_OPERATIONAL):
        super().__init__(CIP_OBJ_IDENTITY)
        self.vendor_id = vendor_id
        self.device_type = device_type
        self.product_code = product_code
        self.revision_major = revision_major
        self.revision_minor = revision_minor
        self.status = status
        self.serial_number = serial_number
        self.product_name = product_name
        self.state = state
        self._publish()

    def _publish(self):
        """(Re)encode the typed fields into instance 1 attribute bytes."""
        name = self.product_name.encode() if isinstance(self.product_name, str) \
            else bytes(self.product_name)
        self.setAttr(1, 1, struct.pack("<H", self.vendor_id))
        self.setAttr(1, 2, struct.pack("<H", self.device_type))
        self.setAttr(1, 3, struct.pack("<H", self.product_code))
        self.setAttr(1, 4, struct.pack("<BB", self.revision_major, self.revision_minor))
        self.setAttr(1, 5, struct.pack("<H", self.status))
        self.setAttr(1, 6, struct.pack("<I", self.serial_number))
        self.setAttr(1, 7, struct.pack("<B", len(name)) + name)

    def listIdentityReplyData(self, socket_addr=b'\x00' * 16):
        """
        Build the identity body used inside a ListIdentity reply CPF item.

        Args:
            socket_addr (bytes): 16-byte sockaddr_in of the device (big-endian
                family/port/addr). Defaults to zeros.

        Returns:
            bytes: Encoded identity item (protocol version through state),
            matching the layout parsed by ``ListIdentifyReply``.
        """
        name = self.product_name.encode() if isinstance(self.product_name, str) \
            else bytes(self.product_name)
        if len(socket_addr) != 16:
            socket_addr = (bytes(socket_addr) + b'\x00' * 16)[:16]
        data = struct.pack("<H", 1)                       # protocol version
        data += socket_addr                               # 16s sockaddr
        data += struct.pack("<H", self.vendor_id)
        data += struct.pack("<H", self.device_type)
        data += struct.pack("<H", self.product_code)
        data += struct.pack("<BB", self.revision_major, self.revision_minor)
        data += struct.pack("<H", self.status)
        data += struct.pack("<I", self.serial_number)
        data += struct.pack("<B", len(name)) + name
        data += struct.pack("<B", self.state)
        return data
