import threading
import socket
import unittest
from unittest import mock
from unittest.mock import patch, MagicMock

import pytest

import ethernetip


# =============================================================================
# Basic Tests
# =============================================================================

class TestBasic(unittest.TestCase):
    def test_ports(self):
        """Test that EtherNet/IP ports are correctly defined."""
        self.assertEqual(ethernetip.ENIP_TCP_PORT, 44818, "TCP port should be 44818")
        self.assertEqual(ethernetip.ENIP_UDP_PORT, 2222, "UDP port should be 2222")


    def test_eip_initialization(self):
        """Test EtherNetIP class initialization."""
        with mock.patch('socket.socket'):
            eip = ethernetip.EtherNetIP()
            self.assertEqual(eip.explicit, [])
            self.assertEqual(eip.assembly,{})
            self.assertEqual(eip.io_state, 0)
            self.assertEqual(eip.ip, "127.0.0.1")
            self.assertEqual(eip.originator_udp_port, ethernetip.ENIP_UDP_PORT)
            self.assertIsNotNone(eip._io_state_lock)


    def test_startio_defaults_to_enip_udp_port(self):
        """Test startIO keeps the historical UDP port by default."""
        with mock.patch('socket.socket') as mock_socket_class, \
                mock.patch('ethernetip.ethernetip.EthernetIOThread') as mock_thread_class:
            mock_socket = MagicMock()
            mock_socket.getsockname.return_value = ("0.0.0.0", ethernetip.ENIP_UDP_PORT)
            mock_socket_class.return_value = mock_socket

            eip = ethernetip.EtherNetIP()
            eip.startIO()

            mock_socket.bind.assert_called_once_with(("0.0.0.0", ethernetip.ENIP_UDP_PORT))
            self.assertEqual(eip.originator_udp_port, ethernetip.ENIP_UDP_PORT)
            mock_thread_class.return_value.start.assert_called_once()


    def test_startio_accepts_ephemeral_udp_port(self):
        """Test startIO can bind an ephemeral UDP listener port."""
        with mock.patch('socket.socket') as mock_socket_class, \
                mock.patch('ethernetip.ethernetip.EthernetIOThread') as mock_thread_class:
            mock_socket = MagicMock()
            mock_socket.getsockname.return_value = ("0.0.0.0", 41234)
            mock_socket_class.return_value = mock_socket

            eip = ethernetip.EtherNetIP()
            eip.startIO(udp_port=0)

            mock_socket.bind.assert_called_once_with(("0.0.0.0", 0))
            self.assertEqual(eip.originator_udp_port, 41234)
            mock_thread_class.return_value.start.assert_called_once()


    def test_explicit_connection_creation(self):
        """Test creating an explicit connection."""
        with mock.patch('socket.socket') as mock_socket:
            mock_socket.return_value.recv.return_value = bytes(23)
            eip = ethernetip.EtherNetIP()
            c1 = eip.explicit_conn()
            c1.sock.connect.assert_called_with(('127.0.0.1', 44818))
            self.assertEqual(len(eip.explicit), 1)


    def _sent_forward_open_cpf(self, mock_socket):
        sent = mock_socket.send.call_args[0][0]
        encap = ethernetip.EncapsulationPacket(sent)
        srr = ethernetip.SendRRPacket(encap.data)
        return ethernetip.CommandSpecificData(srr.data)


    @patch('select.select')
    def test_forward_open_omits_originator_socket_address_by_default(self, mock_select):
        """Test Forward Open defaults to the historical two-item CPF."""
        mock_select.return_value = ([], [], [])
        with mock.patch('socket.socket') as mock_socket_class:
            mock_socket = MagicMock()
            mock_socket_class.return_value = mock_socket
            conn = ethernetip.EtherNetIPExpConnection("192.168.1.100")

            result = conn.sendFwdOpenReq(101, 100, 1)

            self.assertIsNone(result)
            cpf = self._sent_forward_open_cpf(mock_socket)
            udi = ethernetip.UnconnectedDataItem(cpf.data)
            self.assertEqual(cpf.item_count, 2)
            self.assertEqual(len(cpf.data), 4 + udi.length)


    @patch('select.select')
    def test_forward_open_can_include_originator_socket_address(self, mock_select):
        """Test Forward Open can advertise the originator UDP listener port."""
        mock_select.return_value = ([], [], [])
        with mock.patch('socket.socket') as mock_socket_class:
            mock_socket = MagicMock()
            mock_socket_class.return_value = mock_socket
            conn = ethernetip.EtherNetIPExpConnection("192.168.1.100")

            result = conn.sendFwdOpenReq(101, 100, 1, originator_udp_port=41234)

            self.assertIsNone(result)
            cpf = self._sent_forward_open_cpf(mock_socket)
            udi = ethernetip.UnconnectedDataItem(cpf.data)
            socket_item = ethernetip.UnconnectedDataItemHdr(cpf.data[4 + udi.length:])
            socket_info = ethernetip.SocketAddressInfo(socket_item.data)
            self.assertEqual(cpf.item_count, 3)
            self.assertEqual(socket_item.type_id, ethernetip.CommandSpecificData.TYPE_ID_SOCKADDR_INFO_TARGET_ORIG)
            self.assertEqual(socket_item.length, 16)
            self.assertEqual(socket_info.sin_family, socket.AF_INET)
            self.assertEqual(socket_info.sin_port, 41234)


# =============================================================================
# Configuration Tests
# =============================================================================

class TestConfig(unittest.TestCase):
    def test_config_defaults(self):
        """Test default configuration values."""
        config = ethernetip.EtherNetIPConfig()
        assert config.DEFAULT_TIMEOUT == 10
        assert config.IO_SOCKET_SELECT_TIMEOUT == 2
        assert config.RECV_BUFFER_SIZE == 1024
        assert config.RECV_BUFFER_SIZE_LARGE == 4096
        assert config.UDP_IO_RPI_DEFAULT == 100
        assert config.UDP_IO_MIN_RPI == 8
        assert config.FWD_OPEN_RPI_MULTIPLIER == 1000
        assert config.TICK_TIME == 250


    def test_config_customization(self):
        """Test configuration customization."""
        class CustomConfig(ethernetip.EtherNetIPConfig):
            DEFAULT_TIMEOUT = 20
            RECV_BUFFER_SIZE = 2048

        config = CustomConfig()
        assert config.DEFAULT_TIMEOUT == 20
        assert config.RECV_BUFFER_SIZE == 2048
        # Other values should inherit defaults
        assert config.UDP_IO_RPI_DEFAULT == 100


    def test_config_modification(self):
        """Test runtime configuration modification."""
        config = ethernetip.EtherNetIPConfig()
        config.DEFAULT_TIMEOUT = 15
        assert config.DEFAULT_TIMEOUT == 15


# =============================================================================
# Path Construction Tests (mkReqPath)
# =============================================================================

class TestPathConstruction(unittest.TestCase):
    def test_mkreqpath_8bit_values(self):
        """Test path construction with 8-bit values."""
        with mock.patch('socket.socket'):
            sock = ethernetip.EtherNetIPSocket("192.168.1.100")
            # Class=1, Instance=1, Attribute=1
            path = sock.mkReqPath(1, 1, 1)
            assert len(path) > 0
            assert path[0] == 3  # Path length in words


    def test_mkreqpath_16bit_class(self):
        """Test path construction with 16-bit class value (> 255)."""
        with mock.patch('socket.socket'):
            sock = ethernetip.EtherNetIPSocket("192.168.1.100")
            # Class > 255 should use extended format
            path = sock.mkReqPath(300, 1, 1)
            assert len(path) > 0
            # Should contain extended class segment marker (0x21)
            assert 0x21 in path


    def test_mkreqpath_16bit_instance(self):
        """Test path construction with 16-bit instance value (> 255)."""
        with mock.patch('socket.socket'):
            sock = ethernetip.EtherNetIPSocket("192.168.1.100")
            # Instance > 255 should use extended format
            path = sock.mkReqPath(1, 300, 1)
            assert len(path) > 0
            # Should contain extended instance segment marker (0x25)
            assert 0x25 in path


    def test_mkreqpath_16bit_attribute(self):
        """Test path construction with 16-bit attribute value (> 255)."""
        with mock.patch('socket.socket'):
            sock = ethernetip.EtherNetIPSocket("192.168.1.100")
            # Attribute > 255 should use extended format
            path = sock.mkReqPath(1, 1, 300)
            assert len(path) > 0
            # Should contain extended attribute segment marker (0x31)
            assert 0x31 in path


    def test_mkreqpath_no_attribute(self):
        """Test path construction without attribute."""
        with mock.patch('socket.socket'):
            sock = ethernetip.EtherNetIPSocket("192.168.1.100")
            path = sock.mkReqPath(1, 1, None)
            # Should not contain attribute segment
            assert 0x30 not in path
            assert 0x31 not in path


# =============================================================================
# Assembly Registration Tests
# =============================================================================

class TestAssemblyRegistration(unittest.TestCase):
    def test_register_assembly_input(self):
        """Test registering an input assembly."""
        with mock.patch('socket.socket'):
            eip = ethernetip.EtherNetIP()
            conn = eip.explicit_conn()

            bits = eip.registerAssembly(
                ethernetip.EtherNetIP.ENIP_IO_TYPE_INPUT,
                size=2,  # 2 bytes = 16 bits
                inst=101,
                conn=conn
            )

            assert bits is not None
            assert len(bits) == 16  # 2 bytes * 8 bits
            assert conn.inAssem is bits


    def test_register_assembly_output(self):
        """Test registering an output assembly."""
        with mock.patch('socket.socket'):
            eip = ethernetip.EtherNetIP()
            conn = eip.explicit_conn()

            bits = eip.registerAssembly(
                ethernetip.EtherNetIP.ENIP_IO_TYPE_OUTPUT,
                size=1,  # 1 byte = 8 bits
                inst=100,
                conn=conn
            )

            assert bits is not None
            assert len(bits) == 8
            assert conn.outAssem is bits


    def test_register_assembly_duplicate(self):
        """Test registering duplicate assembly returns None."""
        with mock.patch('socket.socket'):
            eip = ethernetip.EtherNetIP()
            conn = eip.explicit_conn()

            # Register once
            bits1 = eip.registerAssembly(
                ethernetip.EtherNetIP.ENIP_IO_TYPE_INPUT,
                size=1,
                inst=101,
                conn=conn
            )

            # Try to register again with same instance and conn
            bits2 = eip.registerAssembly(
                ethernetip.EtherNetIP.ENIP_IO_TYPE_INPUT,
                size=1,
                inst=101,
                conn=conn
            )

            assert bits1 is not None
            assert bits2 is None


# =============================================================================
# Thread Safety Tests
# =============================================================================

class TestThreadSafety(unittest.TestCase):
    def test_io_state_thread_safety(self):
        """Test thread-safe I/O state management."""
        with mock.patch('socket.socket'):
            eip = ethernetip.EtherNetIP()

            # Verify lock exists
            assert hasattr(eip, '_io_state_lock')
            assert isinstance(eip._io_state_lock, type(threading.Lock()))


    def test_prod_state_thread_safety(self):
        """Test thread-safe producer state management."""
        with mock.patch('socket.socket'):
            eip = ethernetip.EtherNetIP()
            conn = eip.explicit_conn()

            # Verify lock exists
            assert hasattr(conn, '_prod_state_lock')
            assert isinstance(conn._prod_state_lock, type(threading.Lock()))


    # def test_concurrent_start_io(self):
    #     """Test concurrent startIO calls don't create duplicate threads."""
    #     with mock.patch('socket.socket'):
    #         eip = ethernetip.EtherNetIP()

    #         def try_start():
    #             eip.startIO()

    #         # Simulate multiple threads calling startIO
    #         threads = [threading.Thread(target=try_start) for _ in range(3)]
    #         for t in threads:
    #             t.start()
    #         for t in threads:
    #             t.join()

    #         # Only one thread should have started
    #         assert eip.io_state == 1

    #         # Cleanup
    #         eip.stopIO()


# =============================================================================
# Attribute Service Tests
# =============================================================================

class TestAttributeServices(unittest.TestCase):
    @patch('socket.socket')
    def setUp(self, mock_socket_class):
        self.mock_socket = MagicMock()
        mock_socket_class.return_value = self.mock_socket
        self.session = ethernetip.EtherNetIPSession("192.168.1.100")
        self.session.session = 12345  # Fake session

    @patch('socket.socket')
    def test_init(self, mock_socket_class):
        """ Test of initialization """
        mock_sock = MagicMock()
        mock_socket_class.return_value = mock_sock

        ip = "192.168.1.100"
        session = ethernetip.EtherNetIPSession(ip)

        # Überprüfe, dass Socket erstellt wurde
        mock_socket_class.assert_called_once_with(socket.AF_INET, socket.SOCK_STREAM)

        # Überprüfe Connection
        mock_sock.connect.assert_called_once_with((ip, ethernetip.ENIP_TCP_PORT))

        # Überprüfe Attribute
        self.assertEqual(session.ipaddr, ip)
        self.assertEqual(session.conn_serial_num, 0)

    def test_destructor_explicit(self):
        """Test of destructor """
        self.session.__del__()
        self.mock_socket.close.assert_called_once()

    @patch('select.select')
    def test_getattrsingle_with_mock(self, mock_select):
        """Test getAttrSingle with mocked socket."""
        
        # build response packet
        data = b"Hallo"
        pkt = self.session.unconnSendValidRsp(service=ethernetip.CI_SRV_GET_ATTR_SINGLE,data=data)
        self.mock_socket.recv.return_value = pkt.pack()
        mock_select.return_value = ([self.mock_socket], [], [])

        # This will fail due to incomplete mocking, but tests the path
        result = self.session.getAttrSingle(
            ethernetip.CIP_OBJ_IDENTITY,
            1,
            1
        )

        # Socket send should have been called
        self.mock_socket.send.assert_called_once()
        mock_select.assert_called_once()
        self.mock_socket.recv.assert_called_once()
        self.assertIsNotNone(result)
        self.assertEqual(result[0], ethernetip.CIP_ROUTER_ERROR_SUCCESS)
        self.assertEqual(result[1], b"Hallo")

    @patch('select.select')
    @patch('random.randint')
    def test_getattrsingle_with_mock_with_check(self, mock_random, mock_select):
        """Test getAttrSingle with mocked socket."""
        
        # build response packet
        data = b"Hallo"
        pkt = self.session.unconnSendValidRsp(service=ethernetip.CI_SRV_GET_ATTR_SINGLE,data=data)
        self.mock_socket.recv.return_value = pkt.pack()
        mock_select.return_value = ([self.mock_socket], [], [])
        mock_random.return_value = 0

        # This will fail due to incomplete mocking, but tests the path
        result = self.session.getAttrSingle(
            ethernetip.CIP_OBJ_IDENTITY,
            1,
            1,
            chk=1,
            chkdata=data
        )

        # Socket send should have been called
        self.mock_socket.send.assert_called_once()
        mock_select.assert_called_once()
        self.mock_socket.recv.assert_called_once()
        self.assertIsNotNone(result)
        self.assertEqual(result[0], ethernetip.CIP_ROUTER_ERROR_SUCCESS)
        self.assertEqual(result[1], b"Hallo")

    @patch('select.select')
    def test_getattrsingle_with_mock_with_check_fail(self, mock_select):
        # test will fail as context does not match (which is generated with random)
        # build response packet
        data = b"Hallo"
        pkt = self.session.unconnSendValidRsp(service=ethernetip.CI_SRV_GET_ATTR_SINGLE,data=data)
        self.mock_socket.recv.return_value = pkt.pack()
        mock_select.return_value = ([self.mock_socket], [], [])

        with self.assertRaises(AssertionError):
            # This will fail due to incomplete mocking, but tests the path
            result = self.session.getAttrSingle(
                ethernetip.CIP_OBJ_IDENTITY,
                1,
                1,
                chk=1,
                chkdata=data
            )

            # Socket send should have been called
            self.mock_socket.send.assert_called_once()
            mock_select.assert_called_once()
            self.mock_socket.recv.assert_called_once()

    @patch('select.select')
    def test_getattrsingle_with_mock_invalid_resp(self, mock_select):
        """Test getAttrSingle with mocked socket and invalid response """
        
        self.mock_socket.recv.return_value = bytes(100)
        mock_select.return_value = ([self.mock_socket], [], [])

        # This will fail due to incomplete mocking, but tests the path
        result = self.session.getAttrSingle(
            ethernetip.CIP_OBJ_IDENTITY,
            1,
            1
        )

        # Socket send should have been called
        self.mock_socket.send.assert_called_once()
        mock_select.assert_called_once()
        self.mock_socket.recv.assert_called_once()
        self.assertIsNone(result)

    @patch('select.select') 
    def test_setattrsingle_string_encoding(self, mock_select):
        """Test setAttrSingle with string value."""
        self.mock_socket.recv.return_value = bytes(100)
        mock_select.return_value = ([self.mock_socket], [], [])

        # Test string encoding
        result = self.session.setAttrSingle(
            ethernetip.CIP_OBJ_TCPIP,
            1,
            6,
            "TestDev"
        )

        # Should have called send
        self.mock_socket.send.assert_called_once()
        mock_select.assert_called_once()
        self.mock_socket.recv.assert_called_once()
        self.assertIsNone(result)


# # =============================================================================
# # Packet Construction Tests
# # =============================================================================

class TestPackageConstruction(unittest.TestCase):
    def test_encapsulation_packet(self):
        """Test EncapsulationPacket construction."""
        pkt = ethernetip.EncapsulationPacket(
            command=ethernetip.EncapsulationPacket.ENCAP_CMD_LISTIDENTITY,
            session=0
        )

        packed = pkt.pack()
        self.assertEqual(len(packed), 24)

        # Unpack and verify
        pkt2 = ethernetip.EncapsulationPacket(packed)
        self.assertEqual(pkt2.command, ethernetip.EncapsulationPacket.ENCAP_CMD_LISTIDENTITY)
        self.assertEqual(pkt2.session, 0)


    def test_command_specific_data(self):
        """Test CommandSpecificData packet."""
        csd = ethernetip.CommandSpecificData(
            item_count=2,
            type_id=ethernetip.CommandSpecificData.TYPE_ID_NULL,
            length=0
        )

        packed = csd.pack()
        self.assertEqual(len(packed), 6)

    def test_forward_open_req_structure(self):
        """Test ForwardOpenReq structure."""
        fwd = ethernetip.ForwardOpenReq()

        # Test default values
        self.assertEqual(fwd.multiplier, 1)
        self.assertEqual(fwd.plen, 9)

        # Pack and verify
        packed = fwd.pack()
        self.assertEqual(len(packed), 41)


    def test_forward_close_req_structure(self):
        """Test ForwardCloseReq structure."""
        fwd = ethernetip.ForwardCloseReq()

        # Pack and verify
        packed = fwd.pack()
        self.assertEqual(len(packed), 17)

# =============================================================================
# Error Code Constants Tests
# =============================================================================

class TestErrorCodeConstants(unittest.TestCase):
    def test_error_codes_defined(self):
        """Test that CIP error codes are properly defined."""
        assert ethernetip.CIP_ROUTER_ERROR_SUCCESS == 0x00
        assert ethernetip.CIP_ROUTER_ERROR_FAILURE == 0x01
        assert ethernetip.CIP_ROUTER_ERROR_INVALID_PARAMETER_VALUE == 0x03
        assert ethernetip.CIP_ROUTER_ERROR_BAD_SERVICE == 0x08


    def test_cip_object_ids(self):
        """Test that CIP object IDs are defined."""
        assert ethernetip.CIP_OBJ_IDENTITY == 0x01
        assert ethernetip.CIP_OBJ_MESSAGE_ROUTER == 0x02
        assert ethernetip.CIP_OBJ_ASSEMBLY == 0x04
        assert ethernetip.CIP_OBJ_TCPIP == 0xF5
        assert ethernetip.CIP_OBJ_ETHERNET_LINK == 0xF6

# =============================================================================
# Session Management Tests
# =============================================================================
class TestSessionManagement(unittest.TestCase):
    def test_session_initialization(self):
        """Test EtherNetIPSession initialization."""
        with mock.patch('socket.socket'):
            session = ethernetip.EtherNetIPSession("192.168.1.100")
            assert session.session == 0
            assert session.ipaddr == "192.168.1.100"


    def test_session_delete(self):
        """Test session delete/cleanup."""
        with mock.patch('socket.socket'):
            session = ethernetip.EtherNetIPSession("192.168.1.100")
            session.session = 12345
            session.__del__()
            assert session.session == 0

# =============================================================================
# Logging Tests
# =============================================================================

class LoggerTests(unittest.TestCase):
    def test_logger_exists(self):
        """Test that logger is properly initialized."""
        assert hasattr(ethernetip, 'logger')
        assert ethernetip.logger.name == 'ethernetip.ethernetip'


# =============================================================================
# Integration Tests
# =============================================================================

class TestIntegrationTests(unittest.TestCase):
    def test_full_io_workflow(self):
        """Test complete I/O setup workflow."""
        with mock.patch('socket.socket'):
            # Create EtherNetIP instance
            eip = ethernetip.EtherNetIP("192.168.1.100")

            # Create explicit connection
            conn = eip.explicit_conn("192.168.1.100")

            # Register assemblies
            input_bits = eip.registerAssembly(
                ethernetip.EtherNetIP.ENIP_IO_TYPE_INPUT,
                size=2,
                inst=101,
                conn=conn
            )

            output_bits = eip.registerAssembly(
                ethernetip.EtherNetIP.ENIP_IO_TYPE_OUTPUT,
                size=2,
                inst=100,
                conn=conn
            )

            self.assertIsNotNone(input_bits)
            self.assertIsNotNone(output_bits)
            self.assertEqual(len(input_bits), 16)
            self.assertEqual(len(output_bits), 16)

            # Verify mapping
            self.assertIs(conn.inAssem, input_bits)
            self.assertIs(conn.outAssem, output_bits)

    def test_multiple_connections(self):
        """Test creating multiple explicit connections."""
        with mock.patch('socket.socket'):
            eip = ethernetip.EtherNetIP()

            conn1 = eip.explicit_conn("192.168.1.100")
            conn2 = eip.explicit_conn("192.168.1.101")
            conn3 = eip.explicit_conn("192.168.1.102")

            self.assertEqual(len(eip.explicit), 3)
            assert conn1.ipaddr == "192.168.1.100"
            assert conn2.ipaddr == "192.168.1.101"
            assert conn3.ipaddr == "192.168.1.102"

    def test_produce(self):
        with mock.patch('socket.socket'):
            eip = ethernetip.EtherNetIP()
            self.assertEqual(eip.io_state, 0)
            eip.startIO()
            self.assertEqual(eip.io_state, 1)
            eip.stopIO()
            self.assertEqual(eip.io_state, 0)
            

    def test_exp_produce(self):
        with mock.patch('socket.socket'):
            conn = ethernetip.EtherNetIPExpConnection("192.168.1.100")
            self.assertEqual(conn.prod_state, 0)
            conn.produce()
            self.assertEqual(conn.prod_state, 1)
            conn.stopProduce()
            self.assertEqual(conn.prod_state, 0)

# # =============================================================================
# # Edge Cases and Error Handling
# # =============================================================================

class TestErrorCases(unittest.TestCase):
    def test_stop_io_when_not_started(self):
        """Test stopping I/O when not started."""
        with mock.patch('socket.socket'):
            eip = ethernetip.EtherNetIP()

            # Should not raise error
            eip.stopIO()
            self.assertEqual(eip.io_state, 0)


    def test_stop_produce_when_not_started(self):
        """Test stopping producer when not started."""
        with mock.patch('socket.socket'):
            conn = ethernetip.EtherNetIPExpConnection("192.168.1.100")

            # Should not raise error
            conn.stopProduce()
            self.assertEqual(conn.prod_state, 0)


# =============================================================================
# Run all tests
# =============================================================================

if __name__ == "__main__":
    pytest.main([__file__, "-v", "--tb=short"])
