import socket
import struct


class SpeculosTransport:
    """Speculos's raw APDU socket: 4-byte big-endian length, then the bytes."""

    def __init__(self, host, port, timeout):
        self.sock = socket.create_connection((host, port), timeout=timeout)

    def _recv(self, n):
        data = b""
        while len(data) < n:
            chunk = self.sock.recv(n - len(data))
            if not chunk:
                raise ConnectionError("Speculos closed the connection")
            data += chunk
        return data

    def exchange(self, apdu):
        self.sock.sendall(struct.pack(">I", len(apdu)) + apdu)
        (length,) = struct.unpack(">I", self._recv(4))
        response = self._recv(length + 2)
        return response[:-2], int.from_bytes(response[-2:], "big")


class HidTransport:
    """A device over USB HID, through ledgercomm (pip install 'ledgercomm[hid]')."""

    def __init__(self):
        from ledgercomm import Transport

        self.transport = Transport(interface="hid", debug=False)

    def exchange(self, apdu):
        sw, data = self.transport.exchange_raw(apdu)
        return bytes(data), sw


def command(transport, ins, length, p1=0, p2=0, data=b"", expected=0x9000):
    reply, sw = transport.exchange(bytes([0xE0, ins, p1, p2, len(data)]) + data)
    if sw != expected or len(reply) != length:
        raise RuntimeError(f"INS {ins:02x} returned {sw:04x} and {len(reply)} bytes, "
                           f"expected {expected:04x} and {length}")
    return reply


def flipped(data):
    return bytes([data[0] ^ 1]) + data[1:]
