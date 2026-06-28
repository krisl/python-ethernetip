import struct
import time
import unittest

import ethernetip
from ethernetip.adapter import (
    EtherNetIPAdapter,
    IO_TYPE_PRODUCE,
    IO_TYPE_CONSUME,
)
from ethernetip.cip_objects import IdentityObject
from ethernetip.ethernetip import EtherNetIPSocket


def _free_port():
    import socket
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


# =============================================================================
# Dispatcher (no sockets)
# =============================================================================

class TestDispatcher(unittest.TestCase):
    def setUp(self):
        self.adapter = EtherNetIPAdapter(identity=IdentityObject(vendor_id=7))
        self.adapter.registerAssembly(150, 4, IO_TYPE_CONSUME)
        self.adapter.registerAssembly(100, 4, IO_TYPE_PRODUCE)

    def _req(self, clas, inst, attr, data=b''):
        return EtherNetIPSocket.mkReqPath(None, clas, inst, attr) + data

    def test_get_identity_vendor(self):
        status, data = self.adapter._dispatchCIP(
            ethernetip.CI_SRV_GET_ATTR_SINGLE,
            self._req(ethernetip.CIP_OBJ_IDENTITY, 1, 1))
        self.assertEqual(status, 0)
        self.assertEqual(struct.unpack("<H", data)[0], 7)

    def test_get_assembly(self):
        self.adapter.assemblies[100].data[:] = b"\x01\x02\x03\x04"
        status, data = self.adapter._dispatchCIP(
            ethernetip.CI_SRV_GET_ATTR_SINGLE,
            self._req(ethernetip.CIP_OBJ_ASSEMBLY, 100, 3))
        self.assertEqual(status, 0)
        self.assertEqual(data, b"\x01\x02\x03\x04")

    def test_set_assembly(self):
        status, _ = self.adapter._dispatchCIP(
            ethernetip.CI_SRV_SET_ATTR_SINGLE,
            self._req(ethernetip.CIP_OBJ_ASSEMBLY, 150, 3, b"\xaa\xbb\xcc\xdd"))
        self.assertEqual(status, 0)
        self.assertEqual(bytes(self.adapter.assemblies[150].data), b"\xaa\xbb\xcc\xdd")

    def test_set_assembly_wrong_size(self):
        status, _ = self.adapter._dispatchCIP(
            ethernetip.CI_SRV_SET_ATTR_SINGLE,
            self._req(ethernetip.CIP_OBJ_ASSEMBLY, 150, 3, b"\xaa"))
        self.assertEqual(status, ethernetip.CIP_ROUTER_ERROR_NOT_ENOUGH_DATA)

    def test_unknown_object(self):
        status, _ = self.adapter._dispatchCIP(
            ethernetip.CI_SRV_GET_ATTR_SINGLE, self._req(0x99, 1, 1))
        self.assertEqual(status, ethernetip.CIP_ROUTER_ERROR_OBJ_DOES_NOT_EXIST)

    def test_unsupported_service(self):
        status, _ = self.adapter._dispatchCIP(
            ethernetip.CI_SRV_START, self._req(ethernetip.CIP_OBJ_IDENTITY, 1, 1))
        self.assertEqual(status, ethernetip.CIP_ROUTER_ERROR_BAD_SERVICE)


# =============================================================================
# Loopback integration: drive the adapter with this library's own client
# =============================================================================

class TestLoopbackIntegration(unittest.TestCase):
    """End-to-end: client (originator) <-> adapter (target) over loopback."""

    OUT_INST = 150   # O->T, scanner writes / adapter consumes
    IN_INST = 100    # T->O, adapter produces / scanner reads
    CFG_INST = 1
    SIZE = 4         # bytes

    def setUp(self):
        ident = IdentityObject(vendor_id=0xABCD, device_type=0x000C,
                               product_code=0x0001, product_name="pytest-adapter")
        self.adapter = EtherNetIPAdapter(ip="127.0.0.1", identity=ident,
                                         tcp_port=_free_port(), udp_port=_free_port())
        self.consumed = self.adapter.registerAssembly(self.OUT_INST, self.SIZE, IO_TYPE_CONSUME)
        self.produced = self.adapter.registerAssembly(self.IN_INST, self.SIZE, IO_TYPE_PRODUCE)
        self.adapter.start()
        time.sleep(0.2)

    def tearDown(self):
        self.adapter.stop()
        time.sleep(0.1)

    def test_register_and_identity(self):
        import socket as _socket
        sess = ethernetip.EtherNetIPSession.__new__(ethernetip.EtherNetIPSession)
        sess.ipaddr = "127.0.0.1"
        sess.conn_serial_num = 0
        sess.session = 0
        sess.sock = _socket.socket(_socket.AF_INET, _socket.SOCK_STREAM)
        sess.sock.connect(("127.0.0.1", self.adapter.tcp_port))
        try:
            self.assertEqual(sess.registerSession(), 0)
            self.assertNotEqual(sess.session, 0)
            status, data = sess.getAttrSingle(ethernetip.CIP_OBJ_IDENTITY, 1, 1)
            self.assertEqual(status, 0)
            self.assertEqual(struct.unpack("<H", data)[0], 0xABCD)
            # product name (attr 7)
            status, name = sess.getAttrSingle(ethernetip.CIP_OBJ_IDENTITY, 1, 7)
            self.assertEqual(status, 0)
            self.assertEqual(name[1:], b"pytest-adapter")
        finally:
            sess.sock.close()

    def test_listidentity(self):
        import socket as _socket
        sess = ethernetip.EtherNetIPSession.__new__(ethernetip.EtherNetIPSession)
        sess.ipaddr = "127.0.0.1"
        sess.conn_serial_num = 0
        sess.session = 0
        sess.sock = _socket.socket(_socket.AF_INET, _socket.SOCK_STREAM)
        sess.sock.connect(("127.0.0.1", self.adapter.tcp_port))
        try:
            lid = sess.listID()
            self.assertIsNotNone(lid)
            self.assertEqual(lid.vendor_id, 0xABCD)
            self.assertEqual(lid.product_name, b"pytest-adapter")
        finally:
            sess.sock.close()

    def test_cyclic_io(self):
        import socket as _socket
        # --- originator session over our test TCP port ---
        eip = ethernetip.EtherNetIP("127.0.0.1")
        conn = ethernetip.EtherNetIPExpConnection.__new__(ethernetip.EtherNetIPExpConnection)
        # initialize base state without auto-connecting to the default port
        conn.ipaddr = "127.0.0.1"
        conn.conn_serial_num = 0
        conn.session = 0
        conn.inAssem = None
        conn.outAssem = None
        conn.otconnid = 0
        conn.toconnid = 0
        conn.otapi = 100
        conn.toapi = 100
        conn.prod_state = 0
        import threading
        conn._prod_state_lock = threading.Lock()
        conn.prod_thread = None
        conn.prodsock = _socket.socket(_socket.AF_INET, _socket.SOCK_DGRAM)
        conn.seqnum = 0
        conn.sock = _socket.socket(_socket.AF_INET, _socket.SOCK_STREAM)
        conn.sock.connect(("127.0.0.1", self.adapter.tcp_port))
        eip.explicit.append(conn)

        # client sends O->T to adapter's UDP port (sendUdpIO hard-codes ENIP_UDP_PORT),
        # so align the module port with our test adapter UDP port for the duration.
        import ethernetip.ethernetip as eipmod
        orig_udp = eipmod.ENIP_UDP_PORT
        eipmod.ENIP_UDP_PORT = self.adapter.udp_port
        try:
            self.assertEqual(conn.registerSession(), 0)

            # originator listens for T->O on an ephemeral port
            client_udp = _free_port()
            eip.startIO(udp_port=client_udp)

            outbits = eip.registerAssembly(eip.ENIP_IO_TYPE_OUTPUT, self.SIZE, self.OUT_INST, conn)
            inbits = eip.registerAssembly(eip.ENIP_IO_TYPE_INPUT, self.SIZE, self.IN_INST, conn)

            res = conn.sendFwdOpenReq(self.IN_INST, self.OUT_INST, self.CFG_INST,
                                      torpi=50, otrpi=50,
                                      originator_udp_port=eip.originator_udp_port)
            self.assertEqual(res, 0, "Forward Open should succeed")

            # adapter -> client (T->O): set the produced buffer, expect client to see it
            self.produced.data[:] = b"\x01\x00\x00\x00"  # bit 0 of byte 0
            conn.produce()  # client starts sending O->T
            time.sleep(0.4)
            self.assertTrue(inbits[0], "client should have consumed T->O input bit")

            # client -> adapter (O->T): set an output bit, expect adapter to consume it
            outbits[8] = True  # bit 0 of byte 1
            time.sleep(0.4)
            self.assertEqual(self.consumed.data[1] & 0x01, 0x01,
                             "adapter should have consumed O->T output bit")

            conn.stopProduce()
            self.assertEqual(conn.sendFwdCloseReq(self.IN_INST, self.OUT_INST, self.CFG_INST), 0)
        finally:
            eipmod.ENIP_UDP_PORT = orig_udp
            try:
                eip.stopIO()
            except Exception:
                pass
            conn.sock.close()
            conn.prodsock.close()

    def _make_originator(self):
        """A minimal originator session/connection bound to the test adapter."""
        import socket as _socket
        import threading
        eip = ethernetip.EtherNetIP("127.0.0.1")
        conn = ethernetip.EtherNetIPExpConnection.__new__(ethernetip.EtherNetIPExpConnection)
        conn.ipaddr = "127.0.0.1"
        conn.conn_serial_num = 0
        conn.session = 0
        conn.inAssem = None
        conn.outAssem = None
        conn.otconnid = 0
        conn.toconnid = 0
        conn.otapi = 100
        conn.toapi = 100
        conn.prod_state = 0
        conn._prod_state_lock = threading.Lock()
        conn.prod_thread = None
        conn.prodsock = _socket.socket(_socket.AF_INET, _socket.SOCK_DGRAM)
        conn.seqnum = 0
        conn.sock = _socket.socket(_socket.AF_INET, _socket.SOCK_STREAM)
        conn.sock.connect(("127.0.0.1", self.adapter.tcp_port))
        eip.explicit.append(conn)
        return eip, conn

    def test_consume_aligns_when_originator_output_is_smaller(self):
        # The adapter registered an 8-byte consume assembly, but the originator
        # sizes its output at 4 bytes. The 4-byte run/idle header must still be
        # stripped so the originator's byte 0 lands on consume byte 0 -- not be
        # shifted by 4. Markers avoid the run/idle pattern (01 00 00 00).
        big_consume = self.adapter.registerAssembly(152, 8, IO_TYPE_CONSUME)
        import ethernetip.ethernetip as eipmod
        orig_udp = eipmod.ENIP_UDP_PORT
        eipmod.ENIP_UDP_PORT = self.adapter.udp_port
        eip, conn = self._make_originator()
        try:
            self.assertEqual(conn.registerSession(), 0)
            eip.startIO(udp_port=_free_port())
            outbits = eip.registerAssembly(eip.ENIP_IO_TYPE_OUTPUT, 4, 152, conn)  # 4-byte output
            eip.registerAssembly(eip.ENIP_IO_TYPE_INPUT, self.SIZE, self.IN_INST, conn)
            res = conn.sendFwdOpenReq(self.IN_INST, 152, self.CFG_INST,
                                      torpi=50, otrpi=50,
                                      originator_udp_port=eip.originator_udp_port)
            self.assertEqual(res, 0, "Forward Open should succeed")

            outbits[1] = True  # assembly byte0 bit1 -> 0x02
            outbits[8] = True  # assembly byte1 bit0 -> 0x01
            conn.produce()
            time.sleep(0.4)
            self.assertEqual(big_consume.data[0], 0x02,
                             "output byte 0 must land on consume byte 0 (run/idle stripped)")
            self.assertEqual(big_consume.data[1], 0x01,
                             "output byte 1 must land on consume byte 1")
            conn.stopProduce()
        finally:
            eipmod.ENIP_UDP_PORT = orig_udp
            try:
                eip.stopIO()
            except Exception:
                pass
            conn.sock.close()
            conn.prodsock.close()

    def test_forward_open_rejects_inverted_directions(self):
        # The adapter must verify the originator referenced each connection point
        # in the correct direction (O->T = consume, T->O = produce), not just by
        # instance number. A swapped config must be rejected, not silently
        # connected (which would serve an empty consume buffer of zeros).
        import ethernetip.ethernetip as eipmod
        orig_udp = eipmod.ENIP_UDP_PORT
        eipmod.ENIP_UDP_PORT = self.adapter.udp_port
        eip, conn = self._make_originator()
        try:
            self.assertEqual(conn.registerSession(), 0)
            eip.startIO(udp_port=_free_port())
            eip.registerAssembly(eip.ENIP_IO_TYPE_OUTPUT, self.SIZE, self.OUT_INST, conn)
            eip.registerAssembly(eip.ENIP_IO_TYPE_INPUT, self.SIZE, self.IN_INST, conn)

            # Correct: inputinst=produce(IN), outputinst=consume(OUT) -> accepted.
            res_ok = conn.sendFwdOpenReq(self.IN_INST, self.OUT_INST, self.CFG_INST,
                                         torpi=50, otrpi=50,
                                         originator_udp_port=eip.originator_udp_port)
            self.assertEqual(res_ok, 0, "matching directions should be accepted")
            conn.sendFwdCloseReq(self.IN_INST, self.OUT_INST, self.CFG_INST)

            # Inverted: O->T now points at the produce assembly -> rejected.
            res_bad = conn.sendFwdOpenReq(self.OUT_INST, self.IN_INST, self.CFG_INST,
                                          torpi=50, otrpi=50,
                                          originator_udp_port=eip.originator_udp_port)
            self.assertEqual(
                res_bad,
                ethernetip.CIP_FWD_OPEN_EXTENDED_STATUS_INVALID_APPLICATION_PATH,
                "inverted directions must be rejected with 0x117")
        finally:
            eipmod.ENIP_UDP_PORT = orig_udp
            try:
                eip.stopIO()
            except Exception:
                pass
            conn.sock.close()
            conn.prodsock.close()


if __name__ == "__main__":
    unittest.main()
