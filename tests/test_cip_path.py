import struct
import unittest

from ethernetip.cip_path import parseReqPath, parseConnectionPath
from ethernetip.ethernetip import EtherNetIPSocket


class TestPathParsing(unittest.TestCase):
    def test_reqpath_roundtrip_8bit(self):
        path = EtherNetIPSocket.mkReqPath(None, 0x01, 1, 7)
        self.assertEqual(parseReqPath(path), (0x01, 1, 7, b''))

    def test_reqpath_roundtrip_16bit(self):
        path = EtherNetIPSocket.mkReqPath(None, 0x1234, 300, 500)
        self.assertEqual(parseReqPath(path), (0x1234, 300, 500, b''))

    def test_reqpath_no_attr(self):
        path = EtherNetIPSocket.mkReqPath(None, 0x04, 100, None)
        self.assertEqual(parseReqPath(path), (0x04, 100, None, b''))

    def test_reqpath_trailing_data(self):
        path = EtherNetIPSocket.mkReqPath(None, 0x04, 100, 3)
        clas, inst, attr, rest = parseReqPath(path + b"\xaa\xbb")
        self.assertEqual((clas, inst, attr), (0x04, 100, 3))
        self.assertEqual(rest, b"\xaa\xbb")

    def test_reqpath_empty(self):
        self.assertEqual(parseReqPath(b''), (None, None, None, b''))

    def test_connection_path_with_key(self):
        # electronic key + class 0x04 + config 0x24/1 + O->T 0x2c/150 + T->O 0x2c/100
        path = struct.pack(">H", 0x3404)
        path += struct.pack("<HHH", 1, 12, 33)            # vendor, devtype, prodcode
        path += struct.pack(">BB", 5, 2)                  # major, minor
        path += struct.pack(">BB", 0x20, 0x04)            # class 0x04
        path += struct.pack("BB", 0x24, 1)                # config inst 1
        path += struct.pack("BB", 0x2c, 150)              # O->T conn point
        path += struct.pack("BB", 0x2c, 100)              # T->O conn point
        key, path_class, points = parseConnectionPath(path)
        self.assertEqual(path_class, 0x04)
        self.assertEqual(points, [1, 150, 100])
        self.assertEqual(key["vendor"], 1)
        self.assertEqual(key["device_type"], 12)
        self.assertEqual(key["product_code"], 33)
        self.assertEqual(key["major"], 5)
        self.assertEqual(key["minor"], 2)


if __name__ == "__main__":
    unittest.main()
