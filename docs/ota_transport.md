# OTA demo local transport model

The OTA demo serializes a fixed-size request and package, then transfers each
byte sequence over a local Unix-domain stream socket. The application-level
test framing used by this prototype is:

| Field | Size | Meaning |
|---|---:|---|
| Sequence number | 4 bytes | Zero-based index of the expected chunk |
| Payload length | 2 bytes | Number of payload bytes in this chunk |
| Payload | Up to 64 bytes | Serialized request or package bytes |

The receiver requires monotonically ordered chunk numbers and the expected
chunk length, including the shorter final chunk. An incomplete stream or an
out-of-order chunk aborts the current transfer before package verification or
installation. Tests separately cover package verification/serialization and
local transport framing/interruption.

This is an application-level local-socket model. The 64-byte chunk size does
not represent a CAN-FD frame payload, and this code does not implement UDS,
ISO-TP, acknowledgement-based retransmission, resume from a saved offset,
physical flash recovery, or power-loss recovery. After an aborted transfer, a
new OTA process can start a fresh session; it does not resume the old stream.
