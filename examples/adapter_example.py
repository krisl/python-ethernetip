"""
Minimal EtherNet/IP adapter (target) example.

Runs a device that a scanner / PLC (or this library's own client, e.g.
``example1.py`` pointed at this host) can connect to:

- Identity is answered out of the box (ListIdentity + Get Attribute Single).
- Assembly 150 (4 bytes) is the O->T "output" data the scanner writes to us.
- Assembly 100 (4 bytes) is the T->O "input" data we serve to the scanner.

While running, we print any output bytes the scanner sends and toggle a bit in
the input data every second so a connected scanner sees it change.
"""

import time

from ethernetip.adapter import EtherNetIPAdapter, IO_TYPE_CONSUME, IO_TYPE_PRODUCE
from ethernetip.cip_objects import IdentityObject


def on_output(data):
    """Called whenever the scanner writes new O->T output data."""
    print("scanner -> adapter (O->T):", data.hex())


def main():
    identity = IdentityObject(vendor_id=0x1234, device_type=0x000C,
                              product_code=0x0001, revision_major=1,
                              revision_minor=0, serial_number=0x00C0FFEE,
                              product_name="python-ethernetip adapter")

    adapter = EtherNetIPAdapter(ip="0.0.0.0", identity=identity)

    # O->T (consumed): the scanner's outputs land here
    adapter.registerAssembly(150, 4, IO_TYPE_CONSUME, on_update=on_output)
    # T->O (produced): our inputs served to the scanner
    produced = adapter.registerAssembly(100, 4, IO_TYPE_PRODUCE)

    adapter.start()
    print("Adapter listening on TCP {0}/UDP {1}".format(
        adapter.tcp_port, adapter.udp_port))

    try:
        toggle = False
        while True:
            time.sleep(1.0)
            toggle = not toggle
            produced.data[0] = 0x01 if toggle else 0x00
    except KeyboardInterrupt:
        pass
    finally:
        adapter.stop()


if __name__ == "__main__":
    main()
