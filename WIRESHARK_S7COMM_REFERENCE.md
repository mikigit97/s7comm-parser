# Wireshark Display Filter Reference: S7 Communication

Protocol: **s7comm**
Source: https://www.wireshark.org/docs/dfref/s/s7comm.html

## Response Data Structure

### Response Data Item Fields

| Field | Description | Type | Size |
|-------|-------------|------|------|
| **s7comm.data.item** | Data item label | Label | - |
| **s7comm.data.returncode** | Return code (0xff = Success) | Unsigned integer (8 bits) | 1 byte |
| **s7comm.data.transportsize** | Transport size (0x04 = BYTE/WORD/DWORD, 0x03 = BIT) | Unsigned integer (8 bits) | 1 byte |
| **s7comm.data.length** | Length of data **in bits** (BIG-ENDIAN) | Unsigned integer (16 bits) | 2 bytes |
| **s7comm.resp.data** | Response data bytes | Byte sequence | Variable |
| **s7comm.data.fillbyte** | Fill byte (0x00 for padding) | Unsigned integer (8 bits) | 1 byte (optional) |

### Structure Pattern

```
[Return Code: 1 byte]
[Transport Size: 1 byte]  ← THIS WAS MISSING IN MY PARSER!
[Length in bits: 2 bytes BIG-ENDIAN]
[Data bytes: (length_bits + 7) / 8 bytes]
[Fill byte: optional, for alignment]
```

### Example from Wireshark:

**Item [1]**: (Success)
- Return code: Success (0xff)
- **Transport size: BYTE/WORD/DWORD (0x04)**  ← KEY FIELD
- Length: 18 (bytes) = 144 bits = 0x0090
- Data: `21000000000200000000000000000006000a`

**Hex representation**:
```
ff 04 00 90  21 00 00 00 00 02 00 00 00 00 00 00 00 00 00 06 00 0a
│  │  │  │   └─────────────── Data (18 bytes) ──────────────────┘
│  │  └──┴── Length: 0x0090 = 144 bits = 18 bytes (BIG-ENDIAN)
│  └──────── Transport size: 0x04 (BYTE/WORD/DWORD)
└─────────── Return code: 0xff (Success)
```

## Transport Size Values

| Value | Meaning | Data Unit |
|-------|---------|-----------|
| 0x03 | BIT | Bits |
| 0x04 | BYTE/WORD/DWORD | Bytes |
| 0x05 | INTEGER | 2 bytes |
| 0x06 | DINTEGER | 4 bytes |
| 0x07 | REAL | 4 bytes (IEEE 754) |

## Error Return Codes

| Value | Meaning |
|-------|---------|
| 0xff | Success |
| 0x00 | Reserved |
| 0x01 | Hardware error |
| 0x03 | Accessing the object not allowed |
| 0x04 | Object does not exist |
| 0x05 | Invalid address requested |
| 0x06 | Data type not supported |
| 0x07 | Data type inconsistent |
| 0x0a | Object access not allowed |

