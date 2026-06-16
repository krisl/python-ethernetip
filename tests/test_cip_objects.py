import struct
import unittest

import ethernetip
from ethernetip.cip_objects import CIPObject, IdentityObject


class TestObjectModel(unittest.TestCase):
    def test_identity_attrs(self):
        ident = IdentityObject(vendor_id=0x1234, device_type=0x000C,
                               product_code=0x0042, revision_major=2,
                               revision_minor=5, serial_number=0xDEADBEEF,
                               product_name="dev")
        self.assertEqual(ident.getAttrSingle(1, 1), (0, struct.pack("<H", 0x1234)))
        self.assertEqual(ident.getAttrSingle(1, 2), (0, struct.pack("<H", 0x000C)))
        self.assertEqual(ident.getAttrSingle(1, 4), (0, struct.pack("<BB", 2, 5)))
        status, name = ident.getAttrSingle(1, 7)
        self.assertEqual(status, 0)
        self.assertEqual(name, struct.pack("<B", 3) + b"dev")

    def test_getattr_unknown(self):
        obj = CIPObject(0x70)
        obj.setAttr(1, 1, b"\x01")
        self.assertEqual(obj.getAttrSingle(2, 1)[0],
                         ethernetip.CIP_ROUTER_ERROR_OBJ_DOES_NOT_EXIST)
        self.assertEqual(obj.getAttrSingle(1, 9)[0],
                         ethernetip.CIP_ROUTER_ERROR_ATTR_NOT_SUPPORTED)

    def test_set_not_settable(self):
        obj = CIPObject(0x70)
        obj.setAttr(1, 1, b"\x01")  # not settable
        self.assertEqual(obj.setAttrSingle(1, 1, b"\x02")[0],
                         ethernetip.CIP_ROUTER_ERROR_ATTR_NOT_SETTABLE)
        obj.setAttr(1, 2, b"\x00", settable=True)
        self.assertEqual(obj.setAttrSingle(1, 2, b"\x09"), (0, b''))
        self.assertEqual(obj.getAttrSingle(1, 2), (0, b"\x09"))

    def test_getattr_all_order(self):
        obj = CIPObject(0x70)
        obj.setAttr(1, 3, b"\x03")
        obj.setAttr(1, 1, b"\x01")
        obj.setAttr(1, 2, b"\x02")
        self.assertEqual(obj.getAttrAll(1), (0, b"\x01\x02\x03"))


if __name__ == "__main__":
    unittest.main()
