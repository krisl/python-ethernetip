"""
EtherNet/IP adapter (target) mode.

This module turns the otherwise client-only library into an EtherNet/IP
**adapter / target** device. It listens for scanner (originator) connections on
TCP 44818, registers sessions, answers explicit CIP requests against a small
object model (see :mod:`ethernetip.cip_objects`), responds to Forward Open /
Forward Close, and exchanges Class 1 cyclic I/O over UDP 2222:

- *Consume* Originator->Target (O->T) "output" data the scanner writes.
- *Produce* Target->Originator (T->O) "input" data we serve to the scanner.

Implicit (cyclic I/O) is the focus; the explicit handling here is the minimal
slice required so a scanner can discover the device and open a connection.

All wire formats are reused from :mod:`ethernetip.ethernetip`; this module only
adds the server-side control plane (listen/accept, request parsing, response
building, connection lifecycle).

Assembly direction follows the device-vendor convention, matching the client's
``EtherNetIP.ENIP_IO_TYPE_*`` constants:

- ``ENIP_IO_TYPE_INPUT`` (0): produced by the adapter (T->O).
- ``ENIP_IO_TYPE_OUTPUT`` (1): consumed by the adapter (O->T).
"""

import random
import select
import socket
import struct
import threading
import time

import dpkt

from .ethernetip import (
    ENIP_TCP_PORT,
    ENIP_UDP_PORT,
    CI_SRV_GET_ALL,
    CI_SRV_SET_ATTR_ALL,
    CI_SRV_GET_ATTR_SINGLE,
    CI_SRV_SET_ATTR_SINGLE,
    CI_SRV_FORWARD_OPEN,
    CI_SRV_FORWARD_CLOSE,
    CI_SRV_UNCONN_SEND,
    CIP_OBJ_ASSEMBLY,
    CIP_ROUTER_ERROR_SUCCESS,
    CIP_ROUTER_ERROR_FAILURE,
    CIP_ROUTER_ERROR_BAD_SERVICE,
    CIP_ROUTER_ERROR_OBJ_DOES_NOT_EXIST,
    CIP_ROUTER_ERROR_NOT_ENOUGH_DATA,
    CIP_ROUTER_ERROR_TOO_MUCH_DATA,
    CIP_FWD_OPEN_EXTENDED_STATUS_VENDOR_OR_PRODUCT_CODE_MISMATCH,
    CIP_FWD_OPEN_EXTENDED_STATUS_INVALID_APPLICATION_PATH,
    CIP_FWD_OPEN_EXTENDED_STATUS_INVALID_CONFIGURATION_SIZE,
    EtherNetIP,
    EncapsulationPacket,
    CommandSpecificData,
    UnconnectedDataItem,
    UnconnectedDataItemResp,
    UnconnectedDataItemHdr,
    ForwardOpenReq,
    ForwardOpenResp,
    ForwardCloseReq,
    ForwardCloseResp,
    RegisterSessionPacket,
    ListServicesReply,
    SocketAddressInfo,
    UdpSendDataPacket,
    UdpRecvDataPacket,
    SendRRPacket,
    config,
    logger,
)
from .cip_objects import IdentityObject
from .cip_path import parseReqPath, parseConnectionPath

# Assembly direction (alias the client constants for a single source of truth).
IO_TYPE_PRODUCE = EtherNetIP.ENIP_IO_TYPE_INPUT   # T->O, served by adapter
IO_TYPE_CONSUME = EtherNetIP.ENIP_IO_TYPE_OUTPUT  # O->T, written by scanner

# Encapsulation header is fixed at 24 bytes.
_ENCAP_HDR_LEN = 24

# O->T Class 1 carries a 32-bit run/idle header ahead of the assembly data.
_RUN_IDLE_LEN = 4


class AdapterAssembly(object):
    """
    A served assembly instance backed by a mutable byte buffer.

    Args:
        inst (int): Assembly instance number.
        size (int): Size in bytes.
        iotype (int): ``IO_TYPE_PRODUCE`` (T->O) or ``IO_TYPE_CONSUME`` (O->T).
        on_update (callable, optional): For consume assemblies, called with the
            fresh ``bytes`` whenever the scanner writes new O->T data.
    """

    def __init__(self, inst, size, iotype, on_update=None):
        self.inst = inst
        self.size = size
        self.iotype = iotype
        self.on_update = on_update
        self.data = bytearray(size)


class AdapterConnection(object):
    """
    State for one established Class 1 I/O connection.

    Attributes mirror the negotiated Forward Open parameters plus runtime state
    (last receive time, T->O sequence counter, producer thread handle).
    """

    def __init__(self, otconnid, toconnid, conn_serial, vendor, orig_serial,
                 originator_ip, originator_udp_port, ot_assembly, to_assembly,
                 otapi_ms, toapi_ms, timeout_mult):
        self.otconnid = otconnid          # O->T (scanner -> adapter), consumed
        self.toconnid = toconnid          # T->O (adapter -> scanner), produced
        self.conn_serial = conn_serial
        self.vendor = vendor
        self.orig_serial = orig_serial
        self.originator_ip = originator_ip
        self.originator_udp_port = originator_udp_port
        self.ot_assembly = ot_assembly    # consumed (O->T)
        self.to_assembly = to_assembly    # produced (T->O)
        self.otapi_ms = otapi_ms
        self.toapi_ms = toapi_ms
        self.timeout_mult = timeout_mult
        self.last_rx = time.time()
        self.seqnum = 0
        self.active = True
        self.prod_thread = None


class EtherNetIPAdapter(object):
    """
    EtherNet/IP adapter (target) device.

    Listens for scanner connections, serves explicit CIP requests against a
    small object model, and runs Class 1 cyclic I/O connections.

    Args:
        ip (str): Local address to bind. Defaults to ``"0.0.0.0"``.
        identity (IdentityObject, optional): Identity object. A default is
            created if omitted, so the adapter is discoverable out of the box.
        tcp_port (int): TCP listen port. Defaults to 44818.
        udp_port (int): UDP I/O port. Defaults to 2222.

    Example:
        >>> adapter = EtherNetIPAdapter(identity=IdentityObject(vendor_id=1))
        >>> out = adapter.registerAssembly(150, 4, IO_TYPE_CONSUME)
        >>> inp = adapter.registerAssembly(100, 4, IO_TYPE_PRODUCE)
        >>> adapter.serveForever()
    """

    def __init__(self, ip="0.0.0.0", identity=None,
                 tcp_port=ENIP_TCP_PORT, udp_port=ENIP_UDP_PORT):
        self.ip = ip
        self.tcp_port = tcp_port
        self.udp_port = udp_port
        self.identity = identity if identity is not None else IdentityObject()
        self.objects = {self.identity.class_id: self.identity}
        self.assemblies = {}              # inst -> AdapterAssembly
        self.connections = {}             # otconnid -> AdapterConnection
        self._conn_lock = threading.Lock()
        self._running = False
        self._tcp_sock = None
        self._udp_sock = None
        self._threads = []
        self._sessions = {}               # client socket -> session handle

    # -- registration --------------------------------------------------------

    def registerObject(self, obj):
        """Register a served :class:`CIPObject` (replaces any existing class)."""
        self.objects[obj.class_id] = obj
        return obj

    def registerAssembly(self, inst, size, iotype, on_update=None):
        """
        Register an assembly instance.

        Args:
            inst (int): Assembly instance number.
            size (int): Size in bytes.
            iotype (int): ``IO_TYPE_PRODUCE`` (T->O) or ``IO_TYPE_CONSUME`` (O->T).
            on_update (callable, optional): Called with fresh bytes when a
                consume (O->T) assembly receives new data.

        Returns:
            AdapterAssembly: the registered assembly (its ``.data`` bytearray is
            the live buffer to read/write).
        """
        asm = AdapterAssembly(inst, size, iotype, on_update)
        self.assemblies[inst] = asm
        return asm

    # -- lifecycle -----------------------------------------------------------

    def start(self):
        """Bind sockets and start the accept / consume / watchdog threads."""
        if self._running:
            return
        self._tcp_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._tcp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._tcp_sock.bind((self.ip, self.tcp_port))
        self._tcp_sock.listen(5)

        self._udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._udp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._udp_sock.bind((self.ip, self.udp_port))

        self._running = True
        self._threads = [
            threading.Thread(target=self._acceptLoop, daemon=True),
            threading.Thread(target=self._consumeLoop, daemon=True),
            threading.Thread(target=self._watchdogLoop, daemon=True),
        ]
        for t in self._threads:
            t.start()

    def stop(self):
        """Stop all connections and threads and close the sockets."""
        if not self._running:
            return
        self._running = False
        with self._conn_lock:
            for conn in list(self.connections.values()):
                conn.active = False
            self.connections.clear()
        for sock in (self._tcp_sock, self._udp_sock):
            try:
                if sock is not None:
                    sock.close()
            except OSError:
                pass

    def serveForever(self):
        """Convenience: :meth:`start` then block until interrupted."""
        self.start()
        try:
            while self._running:
                time.sleep(0.5)
        except KeyboardInterrupt:
            pass
        finally:
            self.stop()

    # -- TCP accept / client handling ---------------------------------------

    def _acceptLoop(self):
        while self._running:
            try:
                inp, _, _ = select.select([self._tcp_sock], [], [], config.IO_SOCKET_SELECT_TIMEOUT)
            except OSError:
                break
            if not inp:
                continue
            try:
                client, addr = self._tcp_sock.accept()
            except OSError:
                break
            t = threading.Thread(target=self._handleClient, args=(client, addr), daemon=True)
            t.start()

    def _handleClient(self, sock, addr):
        try:
            while self._running:
                pkt = self._recvEncap(sock)
                if pkt is None:
                    break
                resp = self._dispatchEncap(sock, addr, pkt)
                if resp is not None:
                    sock.sendall(resp.pack())
        except OSError as exc:
            logger.debug("client %s disconnected: %s", addr, exc)
        finally:
            self._sessions.pop(sock, None)
            try:
                sock.close()
            except OSError:
                pass

    def _recvEncap(self, sock):
        """Read exactly one encapsulation frame (header + declared body)."""
        header = self._recvn(sock, _ENCAP_HDR_LEN)
        if header is None:
            return None
        length = struct.unpack_from("<H", header, 2)[0]
        body = b''
        if length:
            body = self._recvn(sock, length)
            if body is None:
                return None
        pkt = EncapsulationPacket()
        pkt.unpack(header + body)
        return pkt

    @staticmethod
    def _recvn(sock, n):
        """Read exactly ``n`` bytes; return ``None`` on EOF/short read."""
        buf = b''
        while len(buf) < n:
            chunk = sock.recv(n - len(buf))
            if not chunk:
                return None
            buf += chunk
        return buf

    def _dispatchEncap(self, sock, addr, pkt):
        cmd = pkt.command
        ctx = pkt.sender_context
        if cmd == EncapsulationPacket.ENCAP_CMD_REGISTERSESSION:
            handle = random.randint(1, 0x7FFFFFFF)
            self._sessions[sock] = handle
            data = RegisterSessionPacket(protocol_version=1, option_flags=0)
            return EncapsulationPacket(command=cmd, length=len(data), session=handle,
                                       status=0, sender_context=ctx, data=data)
        if cmd == EncapsulationPacket.ENCAP_CMD_UNREGISTERSESSION:
            self._sessions.pop(sock, None)
            return None
        if cmd == EncapsulationPacket.ENCAP_CMD_LISTSERVICES:
            return self._buildListServices(ctx)
        if cmd == EncapsulationPacket.ENCAP_CMD_LISTIDENTITY:
            return self._buildListIdentity(ctx)
        if cmd == EncapsulationPacket.ENCAP_CMD_SENDRRDATA:
            return self._handleSendRRData(sock, addr, pkt)
        logger.debug("unhandled encap command 0x%04x", cmd)
        return None

    # -- explicit / unconnected message handling ----------------------------

    def _handleSendRRData(self, sock, addr, pkt):
        session = self._sessions.get(sock, pkt.session)
        ctx = pkt.sender_context
        srr = SendRRPacket(pkt.data)
        csd = CommandSpecificData(srr.data)          # item_count + null address item
        udi = UnconnectedDataItem(csd.data)          # type_id, length, service
        service = udi.service & 0x7F
        body = udi.data

        if service == CI_SRV_FORWARD_OPEN:
            return self._handleForwardOpen(addr, session, ctx, body)
        if service == CI_SRV_FORWARD_CLOSE:
            return self._handleForwardClose(session, ctx, body)
        if service == CI_SRV_UNCONN_SEND:
            service, body = self._unwrapUnconnSend(body)
            if service is None:
                return self._buildExplicitResponse(session, ctx,
                                                   CI_SRV_UNCONN_SEND,
                                                   CIP_ROUTER_ERROR_FAILURE, b'')

        status, data = self._dispatchCIP(service, body)
        return self._buildExplicitResponse(session, ctx, service, status, data)

    @staticmethod
    def _unwrapUnconnSend(body):
        """
        Unwrap an Unconnected_Send (0x52): strip the connection-manager path,
        tick/timeout, and route path to recover the embedded request.

        Returns ``(service, request_body)`` or ``(None, b'')`` if malformed.
        """
        try:
            _clas, _inst, _attr, rest = parseReqPath(body)
            # rest = [tick][timeout_ticks][embedded_size(H)][embedded service+req][route path]
            embedded_size = struct.unpack_from("<H", rest, 2)[0]
            embedded = rest[4:4 + embedded_size]
            service = embedded[0]
            return (service, embedded[1:])
        except (struct.error, IndexError):
            return (None, b'')

    def _dispatchCIP(self, service, body):
        """Route a parsed CIP request to the object model / assemblies."""
        clas, inst, attr, reqdata = parseReqPath(body)

        if service == CI_SRV_GET_ATTR_SINGLE:
            if clas == CIP_OBJ_ASSEMBLY:
                return self._assemblyGet(inst)
            obj = self.objects.get(clas)
            if obj is None:
                return (CIP_ROUTER_ERROR_OBJ_DOES_NOT_EXIST, b'')
            return obj.getAttrSingle(inst, attr)

        if service == CI_SRV_GET_ALL:
            obj = self.objects.get(clas)
            if obj is None:
                return (CIP_ROUTER_ERROR_OBJ_DOES_NOT_EXIST, b'')
            return obj.getAttrAll(inst)

        if service == CI_SRV_SET_ATTR_SINGLE:
            if clas == CIP_OBJ_ASSEMBLY:
                return self._assemblySet(inst, reqdata)
            obj = self.objects.get(clas)
            if obj is None:
                return (CIP_ROUTER_ERROR_OBJ_DOES_NOT_EXIST, b'')
            return obj.setAttrSingle(inst, attr, reqdata)

        if service == CI_SRV_SET_ATTR_ALL and clas == CIP_OBJ_ASSEMBLY:
            return self._assemblySet(inst, reqdata)

        return (CIP_ROUTER_ERROR_BAD_SERVICE, b'')

    def _assemblyGet(self, inst):
        asm = self.assemblies.get(inst)
        if asm is None:
            return (CIP_ROUTER_ERROR_OBJ_DOES_NOT_EXIST, b'')
        return (CIP_ROUTER_ERROR_SUCCESS, bytes(asm.data))

    def _assemblySet(self, inst, data):
        asm = self.assemblies.get(inst)
        if asm is None:
            return (CIP_ROUTER_ERROR_OBJ_DOES_NOT_EXIST, b'')
        if len(data) < asm.size:
            return (CIP_ROUTER_ERROR_NOT_ENOUGH_DATA, b'')
        if len(data) > asm.size:
            return (CIP_ROUTER_ERROR_TOO_MUCH_DATA, b'')
        asm.data[:] = data
        if asm.on_update is not None:
            asm.on_update(bytes(asm.data))
        return (CIP_ROUTER_ERROR_SUCCESS, b'')

    # -- response builders ---------------------------------------------------

    def _buildExplicitResponse(self, session, ctx, service, status, data):
        # CIP message-router reply: service(0x80|svc) reserved status addsize data
        item = UnconnectedDataItemResp(
            type_id=CommandSpecificData.TYPE_ID_UNCONNECTED_MESSAGE,
            length=len(data) + 4,
            service=(service | UnconnectedDataItem.UNCONN_DATA_ITEM_SERVICE_RESPONSE),
            resv=0, status=status, additional_status_size=0, data=data)
        cpf = CommandSpecificData(type_id=CommandSpecificData.TYPE_ID_NULL,
                                  item_count=2, length=0, data=item)
        srr = SendRRPacket(interface_handle=0, timeout=0, data=cpf)
        return EncapsulationPacket(command=EncapsulationPacket.ENCAP_CMD_SENDRRDATA,
                                   length=len(srr), session=session, status=0,
                                   sender_context=ctx, data=srr)

    def _buildListServices(self, ctx):
        reply = ListServicesReply(version=1,
                                  capability_flags=(ListServicesReply.CAP_CIP_ENCAP_VIA_TCP
                                                    | ListServicesReply.CAP_CIP_VIA_UDP),
                                  name_of_service=b"Communications\x00\x00")
        # CommandSpecificData encodes item_count + the single item's header.
        csd = CommandSpecificData(item_count=1,
                                  type_id=CommandSpecificData.TYPE_ID_LISTSERVICES_RESPONSE,
                                  length=len(reply), data=reply)
        return EncapsulationPacket(command=EncapsulationPacket.ENCAP_CMD_LISTSERVICES,
                                   length=len(csd), status=0, sender_context=ctx, data=csd)

    def _buildListIdentity(self, ctx, target=None):
        ident = self.identity.listIdentityReplyData()
        csd = CommandSpecificData(item_count=1,
                                  type_id=CommandSpecificData.TYPE_ID_LIST_IDENT_RESPONSE,
                                  length=len(ident), data=ident)
        return EncapsulationPacket(command=EncapsulationPacket.ENCAP_CMD_LISTIDENTITY,
                                   length=len(csd), status=0, sender_context=ctx, data=csd)

    # -- Forward Open / Close ------------------------------------------------

    def _handleForwardOpen(self, addr, session, ctx, body):
        fo = ForwardOpenReq(body)
        plen = fo.plen
        path_bytes = fo.data[:plen * 2]
        trailing = fo.data[plen * 2:]
        key, _path_class, points = parseConnectionPath(path_bytes)

        # connection points: [config, O->T, T->O] (config optional)
        if len(points) >= 3:
            ot_inst, to_inst = points[1], points[2]
        elif len(points) == 2:
            ot_inst, to_inst = points[0], points[1]
        else:
            return self._buildForwardOpenFail(session, ctx,
                                              CIP_FWD_OPEN_EXTENDED_STATUS_INVALID_CONFIGURATION_SIZE)

        if not self._checkKey(key):
            return self._buildForwardOpenFail(session, ctx,
                                              CIP_FWD_OPEN_EXTENDED_STATUS_VENDOR_OR_PRODUCT_CODE_MISMATCH)

        ot_asm = self.assemblies.get(ot_inst)
        to_asm = self.assemblies.get(to_inst)
        if ot_asm is None or to_asm is None:
            return self._buildForwardOpenFail(session, ctx,
                                              CIP_FWD_OPEN_EXTENDED_STATUS_INVALID_CONFIGURATION_SIZE)

        # The connection points are positional in the path ([config,] O->T, T->O),
        # but position alone does not guarantee the originator referenced them in
        # the right direction. Verify against how each assembly was registered so
        # a swapped config is rejected loudly instead of "connecting" and then
        # serving an empty consume buffer (all zeros).
        if ot_asm.iotype != IO_TYPE_CONSUME or to_asm.iotype != IO_TYPE_PRODUCE:
            logger.warning(
                "Forward Open rejected: direction mismatch (O->T inst=%d is %s, "
                "T->O inst=%d is %s; expected consume/produce)",
                ot_inst, "consume" if ot_asm.iotype == IO_TYPE_CONSUME else "produce",
                to_inst, "produce" if to_asm.iotype == IO_TYPE_PRODUCE else "consume")
            return self._buildForwardOpenFail(session, ctx,
                                              CIP_FWD_OPEN_EXTENDED_STATUS_INVALID_APPLICATION_PATH)

        # originator T->O UDP endpoint (from sockaddr item if present, else default)
        originator_udp_port = ENIP_UDP_PORT
        if len(trailing) >= 4:
            try:
                hdr = UnconnectedDataItemHdr(trailing)
                sai = SocketAddressInfo(hdr.data)
                if sai.sin_port:
                    originator_udp_port = sai.sin_port
            except (struct.error, IndexError):
                pass

        toconnid = random.randint(1, 0x7FFFFFFF)
        otapi_ms = max(fo.otrpi / config.FWD_OPEN_RPI_MULTIPLIER, config.UDP_IO_MIN_RPI)
        toapi_ms = max(fo.torpi / config.FWD_OPEN_RPI_MULTIPLIER, config.UDP_IO_MIN_RPI)
        timeout_mult = 4 * (2 ** (fo.multiplier & 0x07))

        conn = AdapterConnection(otconnid=fo.otconnid, toconnid=toconnid,
                                 conn_serial=fo.conn_serial, vendor=fo.vendor,
                                 orig_serial=fo.orig_serial, originator_ip=addr[0],
                                 originator_udp_port=originator_udp_port,
                                 ot_assembly=ot_asm, to_assembly=to_asm,
                                 otapi_ms=otapi_ms, toapi_ms=toapi_ms,
                                 timeout_mult=timeout_mult)
        with self._conn_lock:
            self.connections[conn.otconnid] = conn
        self._startProducer(conn)
        logger.info("Forward Open: O->T id=0x%08x inst=%d, T->O id=0x%08x inst=%d",
                    conn.otconnid, ot_inst, conn.toconnid, to_inst)
        return self._buildForwardOpenOk(session, ctx, conn, fo)

    def _checkKey(self, key):
        """Validate an electronic key against Identity (only non-zero fields)."""
        if not key:
            return True
        ident = self.identity
        checks = (
            (key["vendor"], ident.vendor_id),
            (key["device_type"], ident.device_type),
            (key["product_code"], ident.product_code),
        )
        for requested, actual in checks:
            if requested and requested != actual:
                return False
        return True

    def _buildForwardOpenOk(self, session, ctx, conn, fo):
        body = ForwardOpenResp(reserved=b'\x00\x00\x00',
                               otconnid=conn.otconnid, toconnid=conn.toconnid,
                               conn_serial=fo.conn_serial, vendor=fo.vendor,
                               orig_serial=fo.orig_serial,
                               otapi=fo.otrpi, toapi=fo.torpi,
                               appl_reply_size=0, reserved2=0)
        item_data = bytes(body)
        # advertise our T->O UDP endpoint
        sai = SocketAddressInfo(sin_family=socket.AF_INET, sin_port=self.udp_port,
                                sin_addr=0, sin_zero=bytes(8))
        sai_item = UnconnectedDataItemHdr(type_id=CommandSpecificData.TYPE_ID_SOCKADDR_INFO_TARGET_ORIG,
                                          length=len(sai), data=sai)
        item_data += bytes(sai_item)
        return self._wrapForwardResponse(session, ctx, CI_SRV_FORWARD_OPEN,
                                         item_data, item_count=3)

    def _buildForwardOpenFail(self, session, ctx, ext_status):
        # reserved(0) general-status(0x01 connection failure) addsize(1) ext(H)
        item_data = struct.pack("<BBB", 0, CIP_ROUTER_ERROR_FAILURE, 1) \
            + struct.pack("<H", ext_status)
        return self._wrapForwardResponse(session, ctx, CI_SRV_FORWARD_OPEN,
                                         item_data, item_count=2)

    def _handleForwardClose(self, session, ctx, body):
        fc = ForwardCloseReq(body)
        with self._conn_lock:
            target = None
            for conn in self.connections.values():
                if conn.conn_serial == fc.conn_serial:
                    target = conn
                    break
            if target is not None:
                target.active = False
                self.connections.pop(target.otconnid, None)
        vendor = target.vendor if target else fc.vendor
        orig_serial = target.orig_serial if target else 0
        body_resp = ForwardCloseResp(reserved=b'\x00\x00\x00',
                                     conn_serial=fc.conn_serial, vendor=vendor,
                                     orig_serial=orig_serial,
                                     appl_reply_size=0, reserved2=0)
        return self._wrapForwardResponse(session, ctx, CI_SRV_FORWARD_CLOSE,
                                         bytes(body_resp), item_count=2)

    def _wrapForwardResponse(self, session, ctx, service, item_data, item_count):
        # Forward Open/Close replies carry the reserved/status/addsize bytes
        # inside item_data (matching the client parser), so use the plain
        # UnconnectedDataItem header (type_id, length, service).
        item = UnconnectedDataItem(type_id=CommandSpecificData.TYPE_ID_UNCONNECTED_MESSAGE,
                                   length=len(item_data) + 1,
                                   service=(service | UnconnectedDataItem.UNCONN_DATA_ITEM_SERVICE_RESPONSE),
                                   data=item_data)
        cpf = CommandSpecificData(type_id=CommandSpecificData.TYPE_ID_NULL,
                                  item_count=item_count, length=0, data=item)
        srr = SendRRPacket(interface_handle=0, timeout=0, data=cpf)
        return EncapsulationPacket(command=EncapsulationPacket.ENCAP_CMD_SENDRRDATA,
                                   length=len(srr), session=session, status=0,
                                   sender_context=ctx, data=srr)

    # -- UDP I/O plane -------------------------------------------------------

    def _consumeLoop(self):
        while self._running:
            try:
                inp, _, _ = select.select([self._udp_sock], [], [], config.IO_SOCKET_SELECT_TIMEOUT)
            except OSError:
                break
            if not inp:
                continue
            try:
                buf, addr = self._udp_sock.recvfrom(config.RECV_BUFFER_SIZE)
            except OSError:
                break
            if len(buf) < 6:
                continue
            # discriminate I/O (sequenced-address type id 0x8002 at offset 2)
            # from encapsulation (offset 2 = length field) ListIdentity.
            type_id = struct.unpack_from("<H", buf, 2)[0]
            if type_id == CommandSpecificData.TYPE_ID_SEQUENCED_ADDRESS:
                self._consumeIO(buf)
            else:
                self._maybeAnswerUdpListIdentity(buf, addr)

    def _consumeIO(self, buf):
        try:
            pkt = UdpRecvDataPacket(buf)
        except (struct.error, IndexError):
            return
        with self._conn_lock:
            conn = self.connections.get(pkt.conn_id)
        if conn is None:
            return
        payload = pkt.data
        asm = conn.ot_assembly
        if asm is not None and payload:
            # O->T Class 1 carries a 4-byte run/idle header ahead of the assembly
            # data. Strip it unconditionally rather than only when the frame is
            # exactly asm.size + 4: the originator may size its output assembly
            # independently of what we registered (e.g. send just the bytes it
            # needs), and byte 0 must still land on byte 0. Whatever remains is
            # copied up to our assembly size; extra bytes are ignored and a short
            # frame leaves the tail untouched.
            if len(payload) >= _RUN_IDLE_LEN:
                payload = payload[_RUN_IDLE_LEN:]
            n = min(len(payload), asm.size)
            if n:
                asm.data[:n] = payload[:n]
                if asm.on_update is not None:
                    asm.on_update(bytes(asm.data))
        conn.last_rx = time.time()

    def _maybeAnswerUdpListIdentity(self, buf, addr):
        try:
            pkt = EncapsulationPacket()
            pkt.unpack(buf)
        except (struct.error, dpkt.Error):  # pragma: no cover - defensive
            return
        if pkt.command == EncapsulationPacket.ENCAP_CMD_LISTIDENTITY:
            resp = self._buildListIdentity(pkt.sender_context)
            try:
                self._udp_sock.sendto(resp.pack(), addr)
            except OSError:
                pass

    def _startProducer(self, conn):
        conn.prod_thread = threading.Thread(target=self._produceLoop, args=(conn,), daemon=True)
        conn.prod_thread.start()

    def _produceLoop(self, conn):
        while self._running and conn.active:
            self._sendTO(conn)
            time.sleep(conn.toapi_ms / 1000)

    def _sendTO(self, conn):
        data = bytes(conn.to_assembly.data)
        pkt = UdpSendDataPacket(seq_num=conn.seqnum, seq_count=conn.seqnum & 0xFFFF,
                                conn_id=conn.toconnid,
                                len_conn_data=len(data) + 2, data=data)
        conn.seqnum += 1
        try:
            self._udp_sock.sendto(pkt.pack(), (conn.originator_ip, conn.originator_udp_port))
        except OSError as exc:
            logger.debug("T->O send failed: %s", exc)

    def _watchdogLoop(self):
        while self._running:
            time.sleep(0.5)
            now = time.time()
            with self._conn_lock:
                for cid in list(self.connections):
                    conn = self.connections[cid]
                    timeout_s = (conn.otapi_ms * conn.timeout_mult) / 1000
                    if timeout_s > 0 and (now - conn.last_rx) > timeout_s:
                        logger.info("connection 0x%08x timed out", cid)
                        conn.active = False
                        self.connections.pop(cid, None)
