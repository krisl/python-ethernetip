"""
Copyright (C) 2021  Sebastian Block

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
"""

import logging
import random
import select
import socket
import struct
import threading
import time

import dpkt

ENIP_TCP_PORT   = 44818
ENIP_UDP_PORT   = 2222

# Default timeout (seconds) applied to the explicit-messaging TCP socket. Bounds
# both connect() and the blocking recv()s so an unreachable or silent peer can't
# hang the caller indefinitely. Callers may override via the session's timeout.
ENIP_TCP_TIMEOUT = 5.0

# Common Services
CI_SRV_GET_ALL         = 0x01
CI_SRV_SET_ATTR_ALL    = 0x02
CI_SRV_GET_ATTR_LIST   = 0x03
CI_SRV_SET_ATTR_LIST   = 0x04
CI_SRV_RESET           = 0x05
CI_SRV_START           = 0x06
CI_SRV_STOP            = 0x07
CI_SRV_CREATE          = 0x08
CI_SRV_DELETE          = 0x09
CI_SRV_MULTIPLE_SRV    = 0x0A
CI_SRV_APPLY_ATTR      = 0x0D
CI_SRV_GET_ATTR_SINGLE = 0x0E
CI_SRV_SET_ATTR_SINGLE = 0x10
CI_SRV_FIND_NEXT_OBJ   = 0x11
CI_SRV_RESTORE         = 0x15
CI_SRV_SAVE            = 0x16
CI_SRV_NOP             = 0x17
CI_SRV_GET_MEMBER      = 0x18
CI_SRV_SET_MEMBER      = 0x19
CI_SRV_INSERT_MEMBER   = 0x1A
CI_SRV_REMOVE_MEMBER   = 0x1B
CI_SRV_GROUP_SYNC      = 0x1C
CI_SRV_FORWARD_CLOSE   = 0x4E
CI_SRV_UNCONN_SEND     = 0x52
CI_SRV_FORWARD_OPEN    = 0x54

# List of Objects
CIP_OBJ_IDENTITY        = 0x01
CIP_OBJ_MESSAGE_ROUTER  = 0x02
CIP_OBJ_ASSEMBLY        = 0x04
CIP_OBJ_CONNECTION      = 0x05
CIP_OBJ_CONNMANAGER     = 0x06
CIP_OBJ_PARAMETER       = 0x0f
CIP_OBJ_PARAMETER_GROUP = 0x10
CIP_OBJ_DLR             = 0x47
CIP_OBJ_QOS             = 0x48
CIP_OBJ_BASE_SWITCH     = 0x51
CIP_OBJ_SNMP            = 0x52
CIP_OBJ_POWER_MANAGEM   = 0x53
CIP_OBJ_RSTP_BRIDGE     = 0x54
CIP_OBJ_RSTP_PORT       = 0x55
CIP_OBJ_PRP             = 0x56
CIP_OBJ_PRP_NODE_TABLE  = 0x57
CIP_OBJ_CONN_CONF       = 0xF3
CIP_OBJ_PORT            = 0xF4
CIP_OBJ_TCPIP           = 0xF5
CIP_OBJ_ETHERNET_LINK   = 0xF6

# The following are CIP (Ethernet/IP) Generic error codes
CIP_ROUTER_ERROR_SUCCESS                   = 0x00  # We done good...
CIP_ROUTER_ERROR_FAILURE                   = 0x01  # Connection failure
CIP_ROUTER_ERROR_NO_RESOURCE               = 0x02  # Resource(s) unavailable
CIP_ROUTER_ERROR_INVALID_PARAMETER_VALUE   = 0x03  # Obj specific data bad
CIP_ROUTER_ERROR_INVALID_SEG_TYPE          = 0x04  # Invalid segment type in path
CIP_ROUTER_ERROR_INVALID_DESTINATION       = 0x05  # Invalid segment value in path
CIP_ROUTER_ERROR_PARTIAL_DATA              = 0x06  # Not all expected data sent
CIP_ROUTER_ERROR_CONN_LOST                 = 0x07  # Messaging connection lost
CIP_ROUTER_ERROR_BAD_SERVICE               = 0x08  # Unimplemented service code
CIP_ROUTER_ERROR_BAD_ATTR_DATA             = 0x09  # Bad attribute data value
CIP_ROUTER_ERROR_ATTR_LIST_ERROR           = 0x0A  # Get/set attr list failed
CIP_ROUTER_ERROR_ALREADY_IN_REQUESTED_MODE = 0x0B  # Obj already in requested mode
CIP_ROUTER_ERROR_OBJECT_STATE_CONFLICT     = 0x0C  # Obj not in proper mode
CIP_ROUTER_ERROR_OBJ_ALREADY_EXISTS        = 0x0D  # Object already created
CIP_ROUTER_ERROR_ATTR_NOT_SETTABLE         = 0x0E  # Set of get only attr tried
CIP_ROUTER_ERROR_PERMISSION_DENIED         = 0x0F  # Insufficient access permission
CIP_ROUTER_ERROR_DEV_IN_WRONG_STATE        = 0x10  # Device not in proper mode
CIP_ROUTER_ERROR_REPLY_DATA_TOO_LARGE      = 0x11  # Response packet too large
CIP_ROUTER_ERROR_FRAGMENT_PRIMITIVE        = 0x12  # Primitive value will fragment
CIP_ROUTER_ERROR_NOT_ENOUGH_DATA           = 0x13  # Goldilocks complaint #1
CIP_ROUTER_ERROR_ATTR_NOT_SUPPORTED        = 0x14  # Attribute is undefined
CIP_ROUTER_ERROR_TOO_MUCH_DATA             = 0x15  # Goldilocks complaint #2
CIP_ROUTER_ERROR_OBJ_DOES_NOT_EXIST        = 0x16  # Non-existant object specified
CIP_ROUTER_ERROR_NO_FRAGMENTATION          = 0x17  # Fragmentation not active
CIP_ROUTER_ERROR_DATA_NOT_SAVED            = 0x18  # Attr data not previously saved
CIP_ROUTER_ERROR_DATA_WRITE_FAILURE        = 0x19  # Attr data not saved this time
CIP_ROUTER_ERROR_REQUEST_TOO_LARGE         = 0x1A  # Routing failure on request
CIP_ROUTER_ERROR_RESPONSE_TOO_LARGE        = 0x1B  # Routing failure on response
CIP_ROUTER_ERROR_MISSING_LIST_DATA         = 0x1C  # Attr data not found in list
CIP_ROUTER_ERROR_INVALID_LIST_STATUS       = 0x1D  # Returned list of attr w/status
CIP_ROUTER_ERROR_SERVICE_ERROR             = 0x1E  # Embedded service failed
CIP_ROUTER_ERROR_VENDOR_SPECIFIC           = 0x1F  # Vendor specific error
CIP_ROUTER_ERROR_INVALID_PARAMETER         = 0x20  # Invalid parameter
CIP_ROUTER_ERROR_WRITE_ONCE_FAILURE        = 0x21  # Write once previously done
CIP_ROUTER_ERROR_INVALID_REPLY             = 0x22  # Invalid reply received
CIP_ROUTER_ERROR_BAD_KEY_IN_PATH           = 0x25  # Electronic key in path failed
CIP_ROUTER_ERROR_BAD_PATH_SIZE             = 0x26  # Invalid path size
CIP_ROUTER_ERROR_UNEXPECTED_ATTR           = 0x27  # Cannot set attr at this time
CIP_ROUTER_ERROR_INVALID_MEMBER            = 0x28  # Member ID in list nonexistant
CIP_ROUTER_ERROR_MEMBER_NOT_SETTABLE       = 0x29  # Cannot set value of member
CIP_ROUTER_ERROR_UNKNOWN_MODBUS_ERROR      = 0x2B  # Unhandled Modbus Error
CIP_ROUTER_ERROR_STILL_PROCESSING          = 0xFF  # Special marker to indicate we haven't finished processing the request yet

# Extended status in Forward open response
CIP_FWD_OPEN_EXTENDED_STATUS_VENDOR_OR_PRODUCT_CODE_MISMATCH = 0x114
# Invalid produced or consumed application path: a referenced connection point
# does not exist or does not match the requested direction.
CIP_FWD_OPEN_EXTENDED_STATUS_INVALID_APPLICATION_PATH = 0x117
CIP_FWD_OPEN_EXTENDED_STATUS_INVALID_CONFIGURATION_SIZE = 0x126

logger = logging.getLogger(__name__)


class EtherNetIPConfig:
    """
    Centralized configuration for EtherNet/IP implementation.

    Override these defaults by subclassing or setting attributes after instantiation.
    """
    # Network timeouts (in seconds)
    DEFAULT_TIMEOUT = 10
    IO_SOCKET_SELECT_TIMEOUT = 2

    # Buffer sizes (in bytes)
    RECV_BUFFER_SIZE = 1024
    RECV_BUFFER_SIZE_LARGE = 4096

    # Forward Open defaults
    FWD_OPEN_RPI_MULTIPLIER = 1000  # Convert ms to µs
    FWD_OPEN_RANDOM_BASE = 0xE4190000
    FWD_OPEN_RANDOM_RANGE = 0xFFFF

    # UDP I/O timing
    UDP_IO_RPI_DEFAULT = 100  # ms
    UDP_IO_MIN_RPI = 8  # ms

    # Misc
    TICK_TIME = 250  # ticks for unconnected send (250 ticks = 500 ms)
    RANDOM_CONTEXT_MIN = 1
    RANDOM_CONTEXT_MAX = 4026531839


# Global config instance - users can modify this or create their own
config = EtherNetIPConfig()


class EncapsulationPacket(dpkt.Packet):
    # commands
    ENCAP_CMD_NOP                       = 0x0000
    ENCAP_CMD_LISTSERVICES              = 0x0004
    ENCAP_CMD_LISTIDENTITY              = 0x0063
    ENCAP_CMD_LISTINTERFACES            = 0x0064
    ENCAP_CMD_REGISTERSESSION           = 0x0065
    ENCAP_CMD_UNREGISTERSESSION         = 0x0066
    ENCAP_CMD_SENDRRDATA                = 0x006F
    ENCAP_CMD_SENDUNITDATA              = 0x0070
    ENCAP_CMD_INDICATESTATUS            = 0x0072
    ENCAP_CMD_CANCEL                    = 0x0073
    # status
    ENCAP_STATUS_SUCCESS                = 0x0000
    ENCAP_STATUS_INVALID_CMD            = 0x0001
    ENCAP_STATUS_OUT_OF_MEMORY          = 0x0002
    ENCAP_STATUS_INCORRECT_DATA         = 0x0003
    ENCAP_STATUS_INVALID_LENGTH         = 0x0065
    ENCAP_STATUS_UNSUPPORTED_VERSION    = 0x0069

    __byte_order__ = '<'
    __hdr__ = (('command', 'H', 0),
               ('length', 'H', 0),
               ('session', 'I', 0),
               ('status', 'I', 0),
               ('sender_context', '8s', bytes(8)),
               ('options', 'I', 0))


class CommandSpecificData(dpkt.Packet):
    # type ID
    TYPE_ID_NULL                        = 0x0000
    TYPE_ID_LIST_IDENT_RESPONSE         = 0x000C
    TYPE_ID_CONNECTION_BASED            = 0x00A1
    TYPE_ID_CONNECTED_TRANSPORT_PACKET  = 0x00B1
    TYPE_ID_UNCONNECTED_MESSAGE         = 0x00B2
    TYPE_ID_LISTSERVICES_RESPONSE       = 0x0100
    TYPE_ID_SOCKADDR_INFO_ORIG_TARGET   = 0x8000
    TYPE_ID_SOCKADDR_INFO_TARGET_ORIG   = 0x8001
    TYPE_ID_SEQUENCED_ADDRESS           = 0x8002

    __byte_order__ = '<'
    __hdr__ = (('item_count', 'H', 0),
               ('type_id', 'H', 0),
               ('length', 'H', 0))


class UnconnectedDataItem(dpkt.Packet):

    UNCONN_DATA_ITEM_SERVICE_REQUEST  = 0x00
    UNCONN_DATA_ITEM_SERVICE_RESPONSE = 0x80

    __byte_order__ = '<'
    __hdr__ = (('type_id', 'H', 0),
               ('length', 'H', 0),
               ('service', 'B', 0))


class UnconnectedDataItemHdr(dpkt.Packet):
    __byte_order__ = '<'
    __hdr__ = (('type_id', 'H', 0),
               ('length', 'H', 0))


class UnconnectedDataItemResp(dpkt.Packet):
    __byte_order__ = '<'
    __hdr__ = (('type_id', 'H', 0),
               ('length', 'H', 0),
               ('service', 'B', 0),
               ('resv', 'B', 0),
               ('status', 'B', 0),
               ('additional_status_size', 'B', 0))


class ForwardOpenReq(dpkt.Packet):
    # network connection parameter bit offsets
    FORWARD_OPEN_CONN_PARAM_BIT_CONN_SIZE   = 0
    FORWARD_OPEN_CONN_PARAM_BIT_FIXED_VAR   = 9
    FORWARD_OPEN_CONN_PARAM_BIT_PRIORITY    = 10
    FORWARD_OPEN_CONN_PARAM_BIT_CONN_TYPE   = 13
    FORWARD_OPEN_CONN_PARAM_BIT_REDAN_OWN   = 15

    FORWARD_OPEN_CONN_PRIO_LOW              = 0
    FORWARD_OPEN_CONN_PRIO_HIGH             = 1
    FORWARD_OPEN_CONN_PRIO_SCHEDULED        = 2
    FORWARD_OPEN_CONN_PRIO_URGENT           = 3

    FORWARD_OPEN_TRANSPORT_DIRECTION_BIT    = 7
    FORWARD_OPEN_TRANSPORT_TRIGGER_BIT      = 4
    FORWARD_OPEN_TRANSPORT_CLASS_BIT        = 0
    FORWARD_OPEN_TRANSPORT_DIRECTION_CLIENT         = 0
    FORWARD_OPEN_TRANSPORT_DIRECTION_SERVER         = 1
    FORWARD_OPEN_TRANSPORT_TRIGGER_CYCLIC           = 0
    FORWARD_OPEN_TRANSPORT_TRIGGER_CHANGE_OF_STATE  = 1
    FORWARD_OPEN_TRANSPORT_TRIGGER_APPLICATION      = 2
    FORWARD_OPEN_TRANSPORT_CLASS_0                  = 0
    FORWARD_OPEN_TRANSPORT_CLASS_1                  = 1
    FORWARD_OPEN_TRANSPORT_CLASS_2                  = 2
    FORWARD_OPEN_TRANSPORT_CLASS_3                  = 3

    __byte_order__ = '<'
    __hdr__ = (('mkpath', '5s', b"00000"),    # len, 2 path
               ('prio_tick', 'B', 0x0A),      # 4 Bit prio, 4 Bit tick time
               ('timeout_ticks', 'B', 0xF0),
               ('otconnid', 'I', 0xdeadbeef),
               ('toconnid', 'I', 0xaffedead),
               ('conn_serial', 'H', 0x4949),
               ('vendor', 'H', 1),
               ('orig_serial', 'I', 0xbeeff00d),
               ('multiplier', 'B', 1),
               ('reserved', '3s', b"000"),
               ('otrpi', 'I', 0x186a0),       # 100 ms
               ('otparams', 'H', 0x480c),
               ('torpi', 'I', 0x186A0),       # 100 ms
               ('toparams', 'H', 0x2808),
               ('type_trigger', 'B', 0x01),
               ('plen', 'B', 9))


class ForwardOpenResp(dpkt.Packet):
    __byte_order__ = '<'
    __hdr__ = (('reserved', '3s', ''),
               ('otconnid', 'I', 0),
               ('toconnid', 'I', 0),
               ('conn_serial', 'H', 0),
               ('vendor', 'H', 0),
               ('orig_serial', 'I', 0),
               ('otapi', 'I', 0),
               ('toapi', 'I', 0),
               ('appl_reply_size', 'B', 0),
               ('reserved2', 'B', 0))


class ForwardCloseReq(dpkt.Packet):
    __byte_order__ = '<'
    __hdr__ = (('mkpath', '5s', b"00000"),  # len, 2 path
               ('prio_tick', 'B', 0x0A),    # 4 Bit prio, 4 Bit tick time
               ('timeout_ticks', 'B', 0xF0),
               ('conn_serial', 'H', 0x4949),
               ('vendor', 'H', 1),
               ('orig_serial', 'I', 0xbeeff00d),
               ('plen', 'B', 9),
               ('reserved', 'B', 0))


class ForwardCloseResp(dpkt.Packet):
    __byte_order__ = '<'
    __hdr__ = (('reserved', '3s', ''),
               ('conn_serial', 'H', 0),
               ('vendor', 'H', 0),
               ('orig_serial', 'I', 0),
               ('appl_reply_size', 'B', 0),
               ('reserved2', 'B', 0))


class RegisterSessionPacket(dpkt.Packet):
    __byte_order__ = '<'
    __hdr__ = (('protocol_version', 'H', 1),
               ('option_flags', 'H', 0))


class ListServicesReply(dpkt.Packet):
    # capcability flags
    CAP_CIP_ENCAP_VIA_TCP   = 0x0020
    CAP_CIP_VIA_UDP         = 0x0100

    __byte_order__ = '<'
    __hdr__ = (('version', 'H', 0),
               ('capability_flags', 'H', 0),
               ('name_of_service', '16s', ''))


class ListIdentifyReply(dpkt.Packet):
    # status is a bit encoded word
    LIST_IDENT_STATUS_OWNED                     = 0x0001
    LIST_IDENT_STATUS_CONFIGURED                = 0x0004
    LIST_IDENT_STATUS_EXTENDED_DEVICE_STATUS    = 0x00F0
    LIST_IDENT_STATUS_MINOR_RECOVERABLE_FAULT   = 0x0100
    LIST_IDENT_STATUS_MINOR_UNRECOVERABLE_FAULT = 0x0200
    LIST_IDENT_STATUS_MAJOR_RECOVERABLE_FAULT   = 0x0400
    LIST_IDENT_STATUS_MAJOR_UNRECOVERABLE_FAULT = 0x0800
    LIST_IDENT_STATUS_EXTENDED_DEVICE_STATUS2   = 0xF000
    # states
    LIST_IDENT_STATE_NONEXISTENT         = 0x00
    LIST_IDENT_STATE_SELF_TESTING        = 0x01
    LIST_IDENT_STATE_STANDBY             = 0x02
    LIST_IDENT_STATE_OPERATIONAL         = 0x03
    LIST_IDENT_STATE_RECOVERABLE_FAULT   = 0x04
    LIST_IDENT_STATE_UNRECOVERABLE_FAULT = 0x05
    LIST_IDENT_STATE_DEFAULT             = 0xFF

    __byte_order__ = '<'
    __hdr__ = (('version', 'H', 1),
               ('socket_addr', '16s', ''),
               ('vendor_id', 'H', 0),
               ('device_type', 'H', 0),
               ('product_code', 'H', 0),
               ('revision_major', 'B', 0),
               ('revision_minor', 'B', 0),
               ('status', 'H', 0),
               ('serial_no', 'I', 0),
               ('product_name_length', 'B', 0),
               ('product_name', '0s', ''),
               ('state', 'B', 0))

    def unpack(self, buf):
        # product name can be a string upto 32 chars, but python does not
        # support variable string length, so we have to write a little
        # work-a-round and first unpack it check the length and calculate it
        # again
        dpkt.Packet.unpack(self, buf)
        self.__hdr_fmt__ = "<H16sHHHBBHIB" + str(self.product_name_length) + "sB"
        self.__hdr_len__ = struct.calcsize(self.__hdr_fmt__)
        dpkt.Packet.unpack(self, buf)


class SendRRPacket(dpkt.Packet):
    __byte_order__ = '<'
    __hdr__ = (('interface_handle', 'I', 0),
               ('timeout', 'H', 10))


class SocketAddressInfo(dpkt.Packet):
    __byte_order__ = '>'   # big endian
    __hdr__ = (('sin_family', 'H', 0),
               ('sin_port', 'H', 0),
               ('sin_addr', 'I', 0),
               ('sin_zero', '8s', ''))


class UdpSendDataPacket(dpkt.Packet):
    __byte_order__ = '<'
    __hdr__ = (('count', 'H', 2),
               ('type_id_seq_addr', 'H', 0x8002),
               ('len_seq_addr', 'H', 8),
               ('conn_id', 'I', 0),
               ('seq_num', 'I', 0),
               ('type_id_conn_data', 'H', 0x00b1),
               ('len_conn_data', 'H', 12),
               ('seq_count', 'H', 0))


class UdpRecvDataPacket(dpkt.Packet):
    __byte_order__ = '<'
    __hdr__ = (('count', 'H', 2),
               ('type_id_seq_addr', 'H', 0x8002),
               ('len_seq_addr', 'H', 8),
               ('conn_id', 'I', 0),
               ('seq_num', 'I', 0),
               ('type_id_conn_data', 'H', 0x00b1),
               ('length', 'H', 12),
               ('unknown', 'H', 0))  # TODO check for what the first two bytes of data are


class EthernetIOThread(threading.Thread):
    """
    Worker thread for EtherNet/IP I/O operations.

    Args:
        typ (int): Thread type (1=UDP listener, 2=producer)
        enip (EtherNetIP, optional): EtherNetIP instance for type 1
        conn (EtherNetIPExpConnection, optional): Connection instance for type 2
    """

    def __init__(self, typ, enip=None, conn=None):
        self.typ = typ
        self.enip = enip
        self.conn = conn
        threading.Thread.__init__(self)

    def run(self):
        """Execute the thread based on its type."""
        if self.typ == 1:
            self.enip.listenUDP()
        elif self.typ == 2:
            self.conn.prodThread()


class EtherNetIP(object):
    """
    EtherNet/IP class

    :param ip: IP address of the device
    :type ip: str
    """
    ENIP_IO_TYPE_INPUT  = 0
    ENIP_IO_TYPE_OUTPUT = 1

    def __init__(self, ip="127.0.0.1"):
        self.assembly  = {}
        self.explicit  = []
        self.udpsock   = None
        self.originator_udp_port = ENIP_UDP_PORT
        self.udpthread = None
        self.io_state  = 0
        self._io_state_lock = threading.Lock()
        self.ip = ip
        # monotonic timestamp of the last received Class-1 I/O frame, or None if
        # none has arrived yet. Lets originators detect a dropped connection
        # (the producer stopped sending) since UDP itself reports no error.
        self.last_io_recv = None

    def registerAssembly(self, iotype, size, inst, conn):
        """
        Register an assembly instance used to produce IO.

        :param iotype: IO type to register (ENIP_IO_TYPE_INPUT/ENIP_IO_TYPE_OUTPUT)
        :param size: size of the assembly in bytes
        :param inst: instance of the assembly
        :param conn: connection to use

        :returns: array of bits with size of 8 times the size parameter
        """
        if (inst, conn) in self.assembly:
            logger.error("Reg assembly failed for iotype=%s", iotype)
            return None
        bits = []
        for i in range(size * 8):
            bits.append(0)
        self.assembly[(inst, conn)] = (conn, iotype, bits)
        if conn is not None:
            if iotype == EtherNetIP.ENIP_IO_TYPE_INPUT:
                conn.mapIn(bits)
            elif iotype == EtherNetIP.ENIP_IO_TYPE_OUTPUT:
                conn.mapOut(bits)
        return bits

    def startIO(self, udp_port=ENIP_UDP_PORT):
        """
        Start produce IO
        """
        with self._io_state_lock:
            if self.io_state == 0:
                self.udpsock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                self.udpsock.bind(("0.0.0.0", udp_port))
                self.originator_udp_port = self.udpsock.getsockname()[1]
                self.udpthread = EthernetIOThread(1, self)
                self.io_state = 1
                self.udpthread.start()

    def stopIO(self):
        """
        Stop producing IO
        """
        with self._io_state_lock:
            if self.io_state == 1:
                self.io_state = 0
                self.udpsock.close()

    def listenUDP(self):
        """
        Function that is called from IO producing :class:`EthernetIOThread`
        """
        while True:
            with self._io_state_lock:
                if self.io_state != 1:
                    break
            inp, out, err = select.select([self.udpsock], [], [], config.IO_SOCKET_SELECT_TIMEOUT)
            if len(inp) != 0:
                try:
                    buf, addr = self.udpsock.recvfrom(config.RECV_BUFFER_SIZE)
                except OSError:
                    # If we close the socket asynchronously, the recv will
                    # fail
                    with self._io_state_lock:
                        if self.io_state == 0:
                            return
                    raise

                addr = addr[0]
                self.last_io_recv = time.monotonic()
                pkt = UdpRecvDataPacket(buf)

                for inst in self.assembly:
                    conn = self.assembly[inst][0]
                    iotype = self.assembly[inst][1]
                    bits = self.assembly[inst][2]
                    # update i/o
                    if conn.ipaddr == addr and iotype == EtherNetIP.ENIP_IO_TYPE_INPUT and pkt.conn_id == conn.toconnid:
                        conn.last_input_seq_num = pkt.seq_num
                        # Bound to the registered assembly size: if the producer
                        # sends a larger frame than configured, ignore the extra
                        # bytes instead of overrunning the bit list.
                        nbits = len(bits)
                        i = 0
                        for byte in pkt.data:
                            if i >= nbits:
                                break
                            for s in range(8):
                                if i >= nbits:
                                    break
                                bits[i] = bool(byte & (1 << s))
                                i += 1

    def explicit_conn(self, ipaddr=None):
        """
        Create explicit connection

        :param ipaddr: IP address used for the explicit connection
        :type ipaddr: str, optional
        """
        if ipaddr is None:
            ipaddr = self.ip
        exp = EtherNetIPExpConnection(ipaddr)
        self.explicit.append(exp)
        return exp

    def listIDUDP(self, ipaddr=None, timeout=None):
        """
        Send ListIdentify requeset to ipaddr.

        :param ipaddr: IP address to send ListIdentify request to
        :param timeout: Timeout until answer needs to be received (uses config default if None)
        :return: ListIdentify reply or None if no answer received within timeout.
        """
        if timeout is None:
            timeout = config.DEFAULT_TIMEOUT
        udpsock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udpsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        context = random.randint(config.RANDOM_CONTEXT_MIN, config.RANDOM_CONTEXT_MAX)
        pkt = EncapsulationPacket(command=EncapsulationPacket.ENCAP_CMD_LISTIDENTITY,
                                  sender_context=context.to_bytes(8, byteorder='big'))
        if ipaddr is None:
            ipaddr = self.ip
        udpsock.sendto(pkt.pack(), (ipaddr, ENIP_TCP_PORT))
        inp, out, err = select.select([udpsock], [], [], timeout)
        if len(inp) != 0:
            data = udpsock.recv(config.RECV_BUFFER_SIZE)
            pkt = EncapsulationPacket()
            pkt.unpack(data)
            if pkt.status == EncapsulationPacket.ENCAP_STATUS_SUCCESS and pkt.command == EncapsulationPacket.ENCAP_CMD_LISTIDENTITY:
                csd = CommandSpecificData(pkt.data)
                if csd.type_id == CommandSpecificData.TYPE_ID_LIST_IDENT_RESPONSE:
                    lid = ListIdentifyReply(csd.data)
                    return lid
        return None


class EtherNetIPSocket(object):
    """
    Base socket class for EtherNet/IP TCP connections.

    Provides low-level TCP socket functionality for communicating with
    EtherNet/IP devices on port 44818.

    Args:
        ip (str): IP address of the target device

    Attributes:
        ipaddr (str): IP address of the connected device
        sock (socket.socket): TCP socket connection
        conn_serial_num (int): Connection serial number counter
    """

    def __init__(self, ip, timeout=ENIP_TCP_TIMEOUT):
        self.ipaddr = ip
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        # Bound the connect (and subsequent recv) so an unreachable/silent peer
        # raises socket.timeout instead of blocking for the OS connect timeout.
        if timeout is not None:
            self.sock.settimeout(timeout)
        self.sock.connect((self.ipaddr, ENIP_TCP_PORT))
        self.conn_serial_num = 0

    def __del__(self):
        """Close the socket connection."""
        self.sock.close()

    def mkReqPath(self, clas, inst, attr):
        """
        Construct a CIP request path for accessing objects.

        Builds a properly formatted EPATH (Electronic Path) for addressing
        CIP objects, instances, and attributes. Supports both 8-bit and
        16-bit path segments for values > 255.

        Args:
            clas (int): Object class ID (e.g., CIP_OBJ_IDENTITY)
            inst (int): Instance number
            attr (int, optional): Attribute ID. If None, no attribute segment is added.

        Returns:
            bytes: Encoded EPATH ready for CIP messaging
        """
        if clas > 255:
            clas_data = struct.pack("BBH", 0x21, 0, clas)
        else:
            clas_data = struct.pack("BB", 0x20, clas)
        if inst > 255:
            inst_data = struct.pack("BBH", 0x25, 0, inst)
        else:
            inst_data = struct.pack("BB", 0x24, inst)
        attr_data = b''
        if attr is not None:
            if attr > 255:
                attr_data = struct.pack("BBH", 0x31, 0, attr)
            else:
                attr_data = struct.pack("BB", 0x30, attr)
        data = bytes([(int((len(clas_data) + len(inst_data) + len(attr_data)) / 2))])
        data += clas_data
        data += inst_data
        data += attr_data
        return data

    def scanNetwork(self, broadcastAddress="255.255.255.0", timeout=10):
        """
        Scan network for EtherNet/IP devices via broadcast.

        Sends a ListIdentity broadcast request and collects responses from
        all devices on the network. Useful for device discovery.

        Args:
            broadcastAddress (str, optional): Broadcast address to use.
                Defaults to "255.255.255.0".
            timeout (int, optional): Scan duration in seconds. Defaults to 10.

        Returns:
            list[ListIdentifyReply]: List of device identity responses

        Example:
            >>> conn = EtherNetIPSocket("192.168.1.100")
            >>> devices = conn.scanNetwork("192.168.1.255", timeout=5)
            >>> for device in devices:
            ...     print(device.product_name.decode())
        """
        import time
        listOfNodes = []
        udpsock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        # udpsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        udpsock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        context = random.randint(1, 4026531839)
        pkt = EncapsulationPacket(command=EncapsulationPacket.ENCAP_CMD_LISTIDENTITY,
                                  sender_context=context.to_bytes(8, byteorder='big'))
        udpsock.sendto(pkt.pack(), (broadcastAddress, ENIP_TCP_PORT))
        tStart = time.time()
        while time.time() < (tStart + timeout):
            timeout = tStart + timeout - time.time()
            inp, out, err = select.select([udpsock], [], [], timeout)
            if len(inp) != 0:
                data = udpsock.recv(1024)
                pkt = EncapsulationPacket()
                pkt.unpack(data)
                if pkt.status == EncapsulationPacket.ENCAP_STATUS_SUCCESS and pkt.command == EncapsulationPacket.ENCAP_CMD_LISTIDENTITY:
                    csd = CommandSpecificData(pkt.data)
                    if csd.type_id == CommandSpecificData.TYPE_ID_LIST_IDENT_RESPONSE:
                        lid = ListIdentifyReply(csd.data)
                        listOfNodes.append(lid)
        return listOfNodes

    def listID(self):
        """
        Request device identity information.

        Returns:
            ListIdentifyReply: Device identity information, or None on timeout/error

        Example:
            >>> conn = EtherNetIPSocket("192.168.1.100")
            >>> identity = conn.listID()
            >>> if identity:
            ...     print(f"Product: {identity.product_name.decode()}")
            ...     print(f"Vendor ID: {identity.vendor_id}")
        """
        context = random.randint(1, 4026531839)
        pkt = EncapsulationPacket(command=EncapsulationPacket.ENCAP_CMD_LISTIDENTITY,
                                  sender_context=context.to_bytes(8, byteorder='big'))
        self.sock.send(pkt.pack())
        inp, out, err = select.select([self.sock], [], [], 10)
        if len(inp) != 0:
            data = self.sock.recv(1024)
            pkt = EncapsulationPacket()
            pkt.unpack(data)
            if pkt.status == EncapsulationPacket.ENCAP_STATUS_SUCCESS and pkt.command == EncapsulationPacket.ENCAP_CMD_LISTIDENTITY:
                csd = CommandSpecificData(pkt.data)
                if csd.type_id == CommandSpecificData.TYPE_ID_LIST_IDENT_RESPONSE:
                    lid = ListIdentifyReply(csd.data)
                    return lid
        return None

    def listServices(self):
        """
        Request available services from the device.

        Returns:
            ListServicesReply: Services information, or None on timeout/error

        Example:
            >>> conn = EtherNetIPSocket("192.168.1.100")
            >>> services = conn.listServices()
            >>> if services:
            ...     print(f"Capabilities: 0x{services.capability_flags:04X}")
        """
        context = random.randint(1, 4026531839)
        pkt = EncapsulationPacket(command=EncapsulationPacket.ENCAP_CMD_LISTSERVICES,
                                  sender_context=context.to_bytes(8, byteorder='big'))
        self.sock.send(pkt.pack())
        inp, out, err = select.select([self.sock], [], [], 10)
        if len(inp) != 0:
            data = self.sock.recv(1024)
            pkt = EncapsulationPacket()
            pkt.unpack(data)
            if pkt.status == EncapsulationPacket.ENCAP_STATUS_SUCCESS and pkt.command == EncapsulationPacket.ENCAP_CMD_LISTSERVICES:
                csd = CommandSpecificData(pkt.data)
                if csd.type_id == CommandSpecificData.TYPE_ID_LISTSERVICES_RESPONSE:
                    lsr = ListServicesReply(csd.data)
                    return lsr
        return None


class EtherNetIPSession(EtherNetIPSocket):
    """
    EtherNet/IP session management.

    Extends EtherNetIPSocket with session registration capabilities.
    A session must be registered before performing most CIP operations.

    Args:
        ipaddr (str): IP address of the target device

    Attributes:
        session (int): Session handle assigned by the device
    """

    def __init__(self, ipaddr):
        super().__init__(ipaddr)
        self.session = 0

    def __del__(self):
        """Clear session handle."""
        self.session = 0
        super().__del__()

    def registerSession(self):
        """
        Register a session with the device.

        Must be called before performing explicit messaging or I/O operations.

        Returns:
            int: 0 on success, None on failure

        Example:
            >>> session = EtherNetIPSession("192.168.1.100")
            >>> if session.registerSession() == 0:
            ...     print("Session registered successfully")
        """
        context = random.randint(1, 4026531839)
        csd = RegisterSessionPacket(protocol_version=1, option_flag=0)
        pkt = EncapsulationPacket(command=EncapsulationPacket.ENCAP_CMD_REGISTERSESSION,
                                  length=len(csd), sender_context=context.to_bytes(8, byteorder='big'), data=csd)
        self.sock.send(pkt.pack())
        inp, out, err = select.select([self.sock], [], [], 10)
        if len(inp) != 0:
            data = self.sock.recv(1024)
            pkt = EncapsulationPacket()
            pkt.unpack(data)
            if pkt.status == EncapsulationPacket.ENCAP_STATUS_SUCCESS and pkt.command == EncapsulationPacket.ENCAP_CMD_REGISTERSESSION:
                self.session = pkt.session
                return 0
        return None

    def unregisterSession(self):
        """
        Unregister the current session.

        Should be called when closing the connection to properly clean up
        resources on the device.

        Example:
            >>> session = EtherNetIPSession("192.168.1.100")
            >>> session.registerSession()
            >>> # ... do work ...
            >>> session.unregisterSession()
        """
        context = random.randint(1, 4026531839)
        pkt = EncapsulationPacket(command=EncapsulationPacket.ENCAP_CMD_UNREGISTERSESSION,
                                  length=0, session=self.session, sender_context=context.to_bytes(8, byteorder='big'), data=b'')
        self.sock.send(pkt.pack())
        self.session = 0

    def sendEncap(self, command, data):
        context = random.randint(1, 4026531839)
        pkt = EncapsulationPacket(command=command, length=len(data), sender_context=context.to_bytes(8, byteorder='big'), data=data)
        return self.sock.send(pkt.pack())

    def unconnSend(self, service, data, context=0, chk=0, chkdata="\x00", port=None, slot=None):
        if port is not None:
            message_request = struct.pack("HB", (len(data) + 1), service) + data
            if slot is None:
                slot = 0
            route_path = struct.pack("BBBB", 1, 0, port, slot)

            csd = struct.pack("BB", 1, config.TICK_TIME)  # ticks -> timeout
            path = self.mkReqPath(CIP_OBJ_CONNMANAGER, 1, None)
            data = path + csd + message_request + route_path
            service = 0x52

        # sz = len(data) + 17
        # add service field
        dsz = len(data) + 1
        cpf2 = UnconnectedDataItem(type_id=CommandSpecificData.TYPE_ID_UNCONNECTED_MESSAGE,
                                   length=dsz, data=data,
                                   service=(service | UnconnectedDataItem.UNCONN_DATA_ITEM_SERVICE_REQUEST))
        cpf = CommandSpecificData(type_id=CommandSpecificData.TYPE_ID_NULL,
                                  item_count=2, length=0, data=cpf2)
        srr = SendRRPacket(interface_handle=0, timeout=10, data=cpf)
        pkt = EncapsulationPacket(command=EncapsulationPacket.ENCAP_CMD_SENDRRDATA,
                                  length=len(srr), session=self.session,
                                  sender_context=context.to_bytes(8, byteorder='big'), data=srr)
        self.sock.send(pkt.pack())
        inp, out, err = select.select([self.sock], [], [], config.DEFAULT_TIMEOUT)
        if len(inp) != 0:
            data = self.sock.recv(config.RECV_BUFFER_SIZE_LARGE)
            if len(data) > 0:
                pkt = EncapsulationPacket()
                pkt.unpack(data)
                if pkt.status == EncapsulationPacket.ENCAP_STATUS_SUCCESS and \
                        pkt.command == EncapsulationPacket.ENCAP_CMD_SENDRRDATA:
                    srr = SendRRPacket(pkt.data)
                    csd = CommandSpecificData(srr.data)
                    cpf = UnconnectedDataItemResp(csd.data)
                    ret = [cpf.status, cpf.data]
                    if chk != 0:
                        rsppkt = self.unconnSendValidRsp(service, chkdata, context)
                        if str(rsppkt) != str(pkt):
                            logger.error("Packets differ")
                            logger.error(str(rsppkt))
                            logger.error(str(pkt))
                            assert (0)
                    return ret
        return None

    def unconnSendValidRsp(self, service, data, context=0):
        # sz = len(data) + 17
        dsz = len(data) + 1
        cpf2 = UnconnectedDataItemResp(type_id=CommandSpecificData.TYPE_ID_UNCONNECTED_MESSAGE,
                                       length=dsz, data=data,
                                       service=(service | UnconnectedDataItem.UNCONN_DATA_ITEM_SERVICE_RESPONSE))
        cpf = CommandSpecificData(type_id=CommandSpecificData.TYPE_ID_NULL, length=0, data=cpf2)
        srr = SendRRPacket(interface_handle=0, timeout=10, data=cpf)
        pkt = EncapsulationPacket(command=EncapsulationPacket.ENCAP_CMD_SENDRRDATA,
                                  length=len(srr), session=self.session,
                                  sender_context=context.to_bytes(8, 'big'), data=srr)
        return pkt

    def connectedSend(self, service, data, context=0, chk=0, chkdata="\x00", port=None, slot=None):
        message_request = struct.pack("HB", (len(data) + 1), service) + data
        if port is not None:
            if slot is None:
                slot = 0
            route_path = struct.pack("BBBB", 1, 0, port, slot)
        else:
            route_path = b''

        csd = struct.pack("BB", 1, 250)  # 250 ticks -> 500 ms
        path = self.mkReqPath(CIP_OBJ_CONNMANAGER, 1, None)

        return self.unconnSend(0x52, path + csd + message_request + route_path,
                               random.randint(1, 4026531839), chk, chkdata)

    def getAttrSingle(self, clas, inst, attr, data=b'', chk=0, chkdata="\x00", service=CI_SRV_GET_ATTR_SINGLE, port=None, slot=None):
        """
        Read a single attribute from a CIP object.

        Args:
            clas (int): Object class ID (e.g., CIP_OBJ_IDENTITY)
            inst (int): Instance number
            attr (int): Attribute ID to read
            data (bytes, optional): Additional data. Defaults to b''.
            chk (int, optional): Validation check flag. Defaults to 0.
            chkdata (str, optional): Check data. Defaults to "\\x00".
            service (int, optional): CIP service code. Defaults to CI_SRV_GET_ATTR_SINGLE.
            port (int, optional): Backplane port for routing. Defaults to None.
            slot (int, optional): Backplane slot for routing. Defaults to None.

        Returns:
            list: [status, data] where status is CIP error code (0=success),
                  or None on timeout

        Example:
            >>> conn = EtherNetIPSession("192.168.1.100")
            >>> conn.registerSession()
            >>> # Read vendor ID (Identity object, instance 1, attribute 1)
            >>> status, data = conn.getAttrSingle(CIP_OBJ_IDENTITY, 1, 1)
            >>> if status == 0:
            ...     vendor_id = struct.unpack("H", data)[0]
            ...     print(f"Vendor ID: {vendor_id}")
        """
        path = self.mkReqPath(clas, inst, attr)
        return self.unconnSend(service, path + data,
                               random.randint(1, 4026531839), chk, chkdata, port, slot)

    def getAttrAll(self, clas, inst, data=b'', chk=0, chkdata="\x00"):
        """
        Read all attributes from a CIP object instance.

        Retrieves all attributes in a single request. The response
        format depends on the object class definition.

        Args:
            clas (int): Object class ID
            inst (int): Instance number
            data (bytes, optional): Additional data. Defaults to b''.
            chk (int, optional): Validation check flag. Defaults to 0.
            chkdata (str, optional): Check data. Defaults to "\\x00".

        Returns:
            list: [status, data] where status is CIP error code (0=success),
                  or None on timeout

        Example:
            >>> conn = EtherNetIPSession("192.168.1.100")
            >>> conn.registerSession()
            >>> # Read all Identity object attributes
            >>> status, data = conn.getAttrAll(CIP_OBJ_IDENTITY, 1)
            >>> if status == 0:
            ...     print(f"Identity data: {data.hex()}")
        """
        path = self.mkReqPath(clas, inst, None)
        return self.unconnSend(CI_SRV_GET_ALL, path + data,
                               random.randint(1, 4026531839), chk, chkdata)

    def setAttrSingle(self, clas, inst, attr, data):
        """
        Write a single attribute to a CIP object.

        Supports both binary data and string values. Strings are automatically
        encoded with proper length and padding.

        Args:
            clas (int): Object class ID (e.g., CIP_OBJ_TCPIP)
            inst (int): Instance number
            attr (int): Attribute ID to write
            data (bytes or str): Value to write. Strings are auto-encoded.

        Returns:
            list: [status, data] where status is CIP error code (0=success),
                  or None on timeout

        Example:
            >>> conn = EtherNetIPSession("192.168.1.100")
            >>> conn.registerSession()
            >>> # Set hostname (TCP/IP object, instance 1, attribute 6)
            >>> status, _ = conn.setAttrSingle(CIP_OBJ_TCPIP, 1, 6, "MyDevice")
            >>> if status == 0:
            ...     print("Hostname set successfully")
            >>>
            >>> # Set binary attribute
            >>> import struct
            >>> value = struct.pack("I", 12345)
            >>> conn.setAttrSingle(0x84, 1, 10, value)
        """
        if isinstance(data, str):
            # string values need a special attention (add length before and a padding byte behind)
            data_len = len(data)
            data = struct.pack("BB", data_len, 0) + data.encode()
            if data_len & 1:
                data += b"\x00"
        path = self.mkReqPath(clas, inst, attr)
        return self.unconnSend(CI_SRV_SET_ATTR_SINGLE, path + data,
                               random.randint(1, 4026531839), 0, "")

    def setAttrAll(self, clas, inst, data):
        """
        Write all attributes to a CIP object instance.

        Sets all attributes in a single request. The data format
        depends on the object class definition.

        Args:
            clas (int): Object class ID
            inst (int): Instance number
            data (bytes or str): Attribute data. Strings are auto-encoded.

        Returns:
            list: [status, data] where status is CIP error code (0=success),
                  or None on timeout

        Note:
            Not all objects support Set Attribute All service.
            Check the device profile for supported services.

        Example:
            >>> conn = EtherNetIPSession("192.168.1.100")
            >>> conn.registerSession()
            >>> # Set all attributes (format depends on object)
            >>> attr_data = struct.pack("HHI", 1, 2, 3)
            >>> status, _ = conn.setAttrAll(0x64, 1, attr_data)
        """
        if isinstance(data, str):
            # string values need a special attention (add length before and a padding byte behind)
            data_len = len(data)
            data = struct.pack("BB", data_len, 0) + data.encode()
            if data_len & 1:
                data += b"\x00"
        path = self.mkReqPath(clas, inst, None)
        return self.unconnSend(CI_SRV_SET_ATTR_ALL, path + data,
                               random.randint(1, 4026531839), 0, "")

    def resetService(self, inst=1, resetType=0):
        """
        Send reset service to the device.

        Args:
            inst (int, optional): Identity object instance. Defaults to 1.
            resetType (int, optional): Reset type (0=power cycle, 1=return to factory defaults,
                2=return to factory defaults except communication parameters).
                Defaults to 0.

        Returns:
            list: [status, data] or None on timeout

        Warning:
            This will reset the device and interrupt operations!

        Example:
            >>> conn = EtherNetIPSession("192.168.1.100")
            >>> conn.registerSession()
            >>> conn.resetService(resetType=0)  # Warm reset
        """
        path = self.mkReqPath(CIP_OBJ_IDENTITY, inst, attr=None)
        data = struct.pack("B", resetType)
        return self.unconnSend(CI_SRV_RESET, path + data,
                               random.randint(1, 4026531839), 0, "")


class EtherNetIPExpConnection(EtherNetIPSession):
    """
    EtherNet/IP explicit connection with I/O capabilities.

    Combines explicit messaging (request/response) with implicit I/O
    (cyclic data exchange). Supports Forward Open/Close for establishing
    I/O connections and producing/consuming data.

    Args:
        ipaddr (str): IP address of the target device

    Attributes:
        inAssem (list): Input assembly data bits
        outAssem (list): Output assembly data bits
        otconnid (int): Originator-to-Target connection ID
        toconnid (int): Target-to-Originator connection ID
        otapi (int): O->T actual packet interval (ms)
        toapi (int): T->O actual packet interval (ms)
        prod_state (int): Producer thread state (0=stopped, 1=running)
        seqnum (int): Sequence number for UDP packets
    """

    def __init__(self, ipaddr):
        EtherNetIPSession.__init__(self, ipaddr)
        self.inAssem = None
        self.outAssem = None
        self.otconnid = 0
        self.toconnid = 0
        self.otapi = 100
        self.toapi = 100
        self.prod_state = 0
        self._prod_state_lock = threading.Lock()
        self.prod_thread = None
        self.prodsock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.seqnum = 0
        self.last_input_seq_num = 0

    def mapIn(self, inAssem):
        """
        Map input assembly to this connection.

        Args:
            inAssem (list): List of input data bits
        """
        self.inAssem = inAssem

    def mapOut(self, outAssem):
        """
        Map output assembly to this connection.

        Args:
            outAssem (list): List of output data bits
        """
        self.outAssem = outAssem

    def sendFwdOpenReq(self, inputinst, outputinst, configinst, multiplier=1,   # noqa:C901
                       torpi=1000, otrpi=1000, multicast=False, inputsz=None,
                       outputsz=None, fwdo=None, configData=None,
                       keyring_vendor=0, keyring_devicetype=0, keyring_productcode=0,
                       keyring_major=0, keyring_minor=0, keyring_compat=False,
                       path_class=0x04, fixed_connection_size=True,
                       priority=ForwardOpenReq.FORWARD_OPEN_CONN_PRIO_SCHEDULED,
                       direction=ForwardOpenReq.FORWARD_OPEN_TRANSPORT_DIRECTION_CLIENT,
                       trigger=ForwardOpenReq.FORWARD_OPEN_TRANSPORT_TRIGGER_CYCLIC,
                       transport_class=ForwardOpenReq.FORWARD_OPEN_TRANSPORT_CLASS_1,
                       originator_udp_port=None):
        """
        Open an I/O connection with the device (Forward Open).

        Establishes a CIP I/O connection for cyclic data exchange. This is
        required before calling produce() to send output data.

        Args:
            inputinst (int): Input assembly instance number
            outputinst (int): Output assembly instance number
            configinst (int): Configuration assembly instance number
            multiplier (int, optional): Connection timeout multiplier. Defaults to 1.
            torpi (int, optional): Target-to-Originator RPI in ms. Defaults to 1000.
            otrpi (int, optional): Originator-to-Target RPI in ms. Defaults to 1000.
            multicast (bool, optional): Use multicast connection. Defaults to False.
            inputsz (int, optional): Input size in bytes. Auto-detected if None.
            outputsz (int, optional): Output size in bytes. Auto-detected if None.
            fwdo (ForwardOpenReq, optional): Custom request packet. Defaults to None.
            configData (bytes, optional): Configuration data. Defaults to None.
            keyring_vendor (int, optional): Electronic key vendor ID. Defaults to 0.
            keyring_devicetype (int, optional): Electronic key device type. Defaults to 0.
            keyring_productcode (int, optional): Electronic key product code. Defaults to 0.
            keyring_major (int, optional): Electronic key major revision. Defaults to 0.
            keyring_minor (int, optional): Electronic key minor revision. Defaults to 0.
            keyring_compat (bool, optional): Compatibility mode. Defaults to False.
            path_class (int, optional): Connection path class. Defaults to 0x04.
            fixed_connection_size (bool, optional): Fixed vs variable. Defaults to True.
            priority (int, optional): Connection priority. Defaults to SCHEDULED.
            direction (int, optional): Transport direction. Defaults to CLIENT.
            trigger (int, optional): Transport trigger. Defaults to CYCLIC.
            transport_class (int, optional): Transport class. Defaults to CLASS_1.
            originator_udp_port (int, optional): UDP port where the originator
                listens for Target-to-Originator I/O data. If omitted, no socket
                address item is sent and targets use their default behavior.

        Returns:
            int: 0 on success, extended error code on failure, None on timeout

        Note:
            - RPI (Requested Packet Interval) is in milliseconds
            - Connection IDs and actual intervals are stored in instance variables
            - Must call registerSession() before this method

        Example:
            >>> conn = enip.explicit_conn()
            >>> conn.registerSession()
            >>> # Open I/O connection: input=101, output=100, config=1
            >>> result = conn.sendFwdOpenReq(
            ...     inputinst=101,
            ...     outputinst=100,
            ...     configinst=1,
            ...     torpi=100,  # 100ms input rate
            ...     otrpi=100   # 100ms output rate
            ... )
            >>> if result == 0:
            ...     print("Connection opened successfully")
            ...     conn.produce()  # Start sending outputs
        """
        rand = random.randint(1, config.FWD_OPEN_RANDOM_RANGE) + config.FWD_OPEN_RANDOM_BASE
        torpi *= config.FWD_OPEN_RPI_MULTIPLIER
        otrpi *= config.FWD_OPEN_RPI_MULTIPLIER
        if inputsz is None:
            if self.inAssem is not None:
                inputsz = len(self.inAssem) / 8
            else:
                inputsz = 8
        if outputsz is None:
            if self.outAssem is not None:
                outputsz = len(self.outAssem) / 8
            else:
                outputsz = 8
        outputsz += 6  # seq num and run/idle header
        inputsz += 2   # seq num
        if multicast is False:
            mcast = 2  # p2p
        else:
            mcast = 1
        if fixed_connection_size is True:
            fixed = 0
        else:
            fixed = 1  # variable connection size

        type_trigger = (transport_class | direction << ForwardOpenReq.FORWARD_OPEN_TRANSPORT_DIRECTION_BIT
                        | trigger << ForwardOpenReq.FORWARD_OPEN_TRANSPORT_TRIGGER_BIT)

        keyring_maj = keyring_major & 0x7F
        if keyring_compat:
            keyring_maj += 128  # set compatibility flag
        path = (struct.pack(">H", 0x3404)
                + struct.pack("H", keyring_vendor)
                + struct.pack("HH", keyring_devicetype, keyring_productcode)
                + struct.pack(">BB", keyring_maj, keyring_minor))
        if path_class is not None:
            path += struct.pack(">BB", 0x20, path_class)
        if configinst is not None:
            path += struct.pack("B", 0x24) + struct.pack("B", configinst)
        if outputinst is not None:
            path += struct.pack("B", 0x2c) + struct.pack("B", outputinst)
        if inputinst is not None:
            path += struct.pack("B", 0x2c) + struct.pack("B", inputinst)
        plen = int(len(path) / 2)
        if configData is not None:
            # 0x80 = simple data segment, with length in words => max 512 bytes of data
            if len(configData) > 512:
                return 1
            path += struct.pack("BB", 0x80, int(len(configData) / 2))
            path += configData
            plen = int(len(path) / 2)
        if fwdo is None:
            self.conn_serial_num += 1
            fwdo = ForwardOpenReq(otconnid=rand, toconnid=rand - 1,
                                  conn_serial=self.conn_serial_num,
                                  multiplier=multiplier,
                                  mkpath=self.mkReqPath(clas=0x06, inst=0x01, attr=None),
                                  torpi=torpi,
                                  otrpi=otrpi,
                                  toparams=(int(inputsz)
                                            | (priority << ForwardOpenReq.FORWARD_OPEN_CONN_PARAM_BIT_PRIORITY)
                                            | (fixed << ForwardOpenReq.FORWARD_OPEN_CONN_PARAM_BIT_FIXED_VAR)
                                            | (mcast << ForwardOpenReq.FORWARD_OPEN_CONN_PARAM_BIT_CONN_TYPE)),
                                  otparams=(int(outputsz)
                                            | (priority << ForwardOpenReq.FORWARD_OPEN_CONN_PARAM_BIT_PRIORITY)
                                            | (fixed << ForwardOpenReq.FORWARD_OPEN_CONN_PARAM_BIT_FIXED_VAR)
                                            | (0x2 << ForwardOpenReq.FORWARD_OPEN_CONN_PARAM_BIT_CONN_TYPE)),
                                  type_trigger=type_trigger,
                                  plen=plen,
                                  data=path)
        # add service field
        dsz = len(fwdo) + 1
        cpf2 = UnconnectedDataItem(type_id=CommandSpecificData.TYPE_ID_UNCONNECTED_MESSAGE,
                                   length=dsz, data=fwdo,
                                   service=(CI_SRV_FORWARD_OPEN | UnconnectedDataItem.UNCONN_DATA_ITEM_SERVICE_REQUEST))
        item_count = 2
        cpf_data = bytes(cpf2)
        if originator_udp_port is not None:
            socket_info = SocketAddressInfo(sin_family=socket.AF_INET,
                                            sin_port=originator_udp_port,
                                            sin_addr=0,
                                            sin_zero=bytes(8))
            socket_item = UnconnectedDataItemHdr(type_id=CommandSpecificData.TYPE_ID_SOCKADDR_INFO_TARGET_ORIG,
                                                 length=len(socket_info),
                                                 data=socket_info)
            item_count = 3
            cpf_data += bytes(socket_item)
        cpf = CommandSpecificData(type_id=CommandSpecificData.TYPE_ID_NULL,
                                  item_count=item_count, length=0, data=cpf_data)
        srr = SendRRPacket(interface_handle=0, timeout=0, data=cpf)
        pkt = EncapsulationPacket(command=EncapsulationPacket.ENCAP_CMD_SENDRRDATA,
                                  length=len(srr), session=self.session,
                                  sender_context=random.randint(1, 4026531839).to_bytes(8, byteorder='big'),
                                  data=srr)
        self.sock.send(pkt.pack())
        inp, out, err = select.select([self.sock], [], [], 10)
        if len(inp) != 0:
            data = self.sock.recv(1024)
            pkt = EncapsulationPacket()
            pkt.unpack(data)
            if pkt.status == EncapsulationPacket.ENCAP_STATUS_SUCCESS \
               and pkt.command == EncapsulationPacket.ENCAP_CMD_SENDRRDATA:
                srr = SendRRPacket(pkt.data)
                csd = CommandSpecificData(srr.data)
                udi = UnconnectedDataItem(csd.data)
                if udi.data[1] == 0:  # Forward Open Status
                    fworsp = ForwardOpenResp(udi.data)
                    if csd.item_count > 2:
                        # socket address info O->T
                        ucdih = UnconnectedDataItemHdr(fworsp.data)
                        otaddrinfo = SocketAddressInfo(ucdih.data)
                        if b'' != otaddrinfo.data:
                            ucdih2 = UnconnectedDataItemHdr(otaddrinfo.data)
                            # toaddrinfo = SocketAddressInfo(ucdih2.data)
                            SocketAddressInfo(ucdih2.data)
                    self.otconnid = fworsp.otconnid
                    self.toconnid = fworsp.toconnid
                    self.otapi = fworsp.otapi / config.FWD_OPEN_RPI_MULTIPLIER
                    if self.otapi < config.UDP_IO_MIN_RPI:
                        self.otapi = config.UDP_IO_MIN_RPI
                    self.toapi = fworsp.toapi / config.FWD_OPEN_RPI_MULTIPLIER
                    if self.toapi < config.UDP_IO_MIN_RPI:
                        self.toapi = config.UDP_IO_MIN_RPI
                    return 0
                elif udi.data[1] == 0x01:  # Forward open failed with Connection Failure
                    if udi.data[2] > 0:
                        extended_status, = struct.unpack("H", udi.data[3:5])
                        return extended_status
        return None

    def sendFwdCloseReq(self, inputinst, outputinst, configinst, path_class=0x04,
                        connection_serialno=None, fwdc=None):
        """
        Close an I/O connection with the device (Forward Close).

        Terminates a previously opened CIP I/O connection. Should be called
        after stopProduce() to properly clean up resources.

        Args:
            inputinst (int): Input assembly instance number (must match Forward Open)
            outputinst (int): Output assembly instance number (must match Forward Open)
            configinst (int): Configuration assembly instance (must match Forward Open)
            path_class (int, optional): Connection path class. Defaults to 0x04.
            connection_serialno (int, optional): Connection serial number.
                Uses instance serial if None. Defaults to None.
            fwdc (ForwardCloseReq, optional): Custom request packet. Defaults to None.

        Returns:
            int: 0 on success, None on timeout/error

        Note:
            Always call stopProduce() before closing the connection to
            stop the producer thread gracefully.

        Example:
            >>> # Close I/O connection
            >>> conn.stopProduce()  # Stop producer first!
            >>> result = conn.sendFwdCloseReq(
            ...     inputinst=101,
            ...     outputinst=100,
            ...     configinst=1
            ... )
            >>> if result == 0:
            ...     print("Connection closed successfully")
            >>> conn.unregisterSession()
        """
        path = struct.pack(">BBB", 0x20, path_class, 0x24) + struct.pack("B", configinst)
        if outputinst is not None:
            path += struct.pack("B", 0x2c) + struct.pack("B", outputinst)
        if inputinst is not None:
            path += struct.pack("B", 0x2c) + struct.pack("B", inputinst)
        plen = int(len(path) / 2)
        if connection_serialno is None:
            conn_serial_num = self.conn_serial_num
        else:
            conn_serial_num = connection_serialno
        if fwdc is None:
            fwdc = ForwardCloseReq(conn_serial=conn_serial_num,
                                   mkpath=self.mkReqPath(clas=0x06, inst=0x01, attr=None),
                                   plen=plen,
                                   data=path)
        # add service field
        dsz = len(fwdc) + 1
        cpf2 = UnconnectedDataItem(type_id=CommandSpecificData.TYPE_ID_UNCONNECTED_MESSAGE,
                                   length=dsz, data=fwdc,
                                   service=(CI_SRV_FORWARD_CLOSE | UnconnectedDataItem.UNCONN_DATA_ITEM_SERVICE_REQUEST))
        cpf = CommandSpecificData(type_id=CommandSpecificData.TYPE_ID_NULL,
                                  item_count=2, length=0, data=cpf2)
        srr = SendRRPacket(interface_handle=0, timeout=0, data=cpf)
        pkt = EncapsulationPacket(command=EncapsulationPacket.ENCAP_CMD_SENDRRDATA,
                                  length=len(srr), session=self.session,
                                  sender_context=random.randint(1, 4026531839).to_bytes(8, byteorder='big'),
                                  data=srr)
        self.sock.send(pkt.pack())
        inp, out, err = select.select([self.sock], [], [], 10)
        if len(inp) != 0:
            data = self.sock.recv(1024)
            pkt = EncapsulationPacket()
            pkt.unpack(data)
            if pkt.status == EncapsulationPacket.ENCAP_STATUS_SUCCESS \
               and pkt.command == EncapsulationPacket.ENCAP_CMD_SENDRRDATA:
                srr = SendRRPacket(pkt.data)
                csd = CommandSpecificData(srr.data)
                udi = UnconnectedDataItem(csd.data)
                ForwardCloseResp(udi.data)
                return 0
        return None

    def sendUdpIO(self, runidle=True):
        """
        Send output data via UDP to the device.

        Packs output assembly bits into bytes and transmits them with
        proper sequencing and connection headers.

        Args:
            runidle (bool, optional): Include run/idle header. Defaults to True.

        Note:
            Called automatically by producer thread. Usually not called directly.
        """
        output = b""
        if runidle:
            output += b"\x01\x00\x00\x00"
        cnt = 0
        val = 0
        for bit in self.outAssem:
            if bit is True:
                val += 1 << cnt
            cnt += 1
            if cnt == 8:
                cnt = 0
                output += struct.pack("B", val)
                val = 0

        pkt = UdpSendDataPacket(seq_num=self.seqnum, seq_count=self.seqnum & 0xffff,
                                conn_id=self.otconnid,
                                len_conn_data=int((len(self.outAssem) / 8) + 6),
                                data=output)
        self.seqnum += 1
        self.prodsock.sendto(pkt.pack(), (self.ipaddr, ENIP_UDP_PORT))

    def prodThread(self):
        """
        Producer thread main loop.

        Continuously sends output data at the configured rate (otapi).
        Thread-safe with proper locking.

        Note:
            Internal method - started by produce(), stopped by stopProduce().
        """
        import time
        while True:
            with self._prod_state_lock:
                if self.prod_state != 1:
                    break
            self.sendUdpIO()
            time.sleep(self.otapi / 1000)

    def produce(self):
        """
        Start the output producer thread.

        Begins cyclic transmission of output data to the device.
        Thread-safe - can be called multiple times without issues.

        Example:
            >>> conn = enip.explicit_conn()
            >>> conn.registerSession()
            >>> conn.sendFwdOpenReq(101, 100, 1)
            >>> conn.produce()  # Start sending outputs
        """
        with self._prod_state_lock:
            if self.prod_state == 0:
                self.prod_thread = EthernetIOThread(2, None, self)
                self.prod_state = 1
                self.prod_thread.start()

    def stopProduce(self):
        """
        Stop the output producer thread.

        Stops cyclic transmission of output data. Thread-safe.

        Example:
            >>> conn.stopProduce()  # Stop sending outputs
            >>> conn.sendFwdCloseReq(101, 100, 1)
        """
        with self._prod_state_lock:
            if self.prod_state == 1:
                self.prod_state = 0
