# S7comm Parser - Extract Sensor Values from PCAP Files

## 📋 Overview

This tool extracts sensor values from S7comm network captures (PCAP files) containing communication between HMI and PLC systems. It parses S7comm protocol packets and decodes sensor values based on a sensor-to-address mapping file.

**Perfect for:** Analyzing periodic sensor readings, industrial control system monitoring, and ICS network analysis.

---

## 🚀 Quick Start

### Prerequisites

1. **Wireshark** installed (includes tshark)
   - Download: https://www.wireshark.org/download.html
   - Default path: `C:\Program Files\Wireshark\tshark.exe` (Windows)

2. **Python 3.7+** with pandas library
   ```bash
   pip install pandas
   ```

### Basic Usage

```bash
python s7comm_parser.py --pcap <your_capture.pcapng> --sensors <sensor_mapping.csv>
```

**Example:**
```bash
python s7comm_parser.py --pcap capture.pcapng --sensors sensors.csv --max-packets 100
```

---

## 📁 Required Input Files

### 1. PCAP File (Network Capture)
- **Format:** `.pcap` or `.pcapng`
- **Content:** S7comm network traffic between HMI and PLC
- **How to get it:** Use Wireshark to capture traffic on port 102

### 2. Sensor Mapping CSV
- **Format:** CSV file with sensor definitions
- **Required columns:**
  - `Tag Name` - Sensor name (e.g., `PT115_1p.PV`, `SOV407p.Ack`)
  - `Address` - PLC address in format `DB#,{X|D|W|B|I|R}#`
  - `Data Type` - `Boolean`, `Float`, `Long`, `Word`, `Int`, or `Byte`

**Example sensor mapping CSV:**
```csv
Tag Name,Address,Data Type
PT115_1p.PV,DB189,R9,Float
PT115_1p.Ack,DB189,X5.0,Boolean
SOV407p.Cond,DB94,X0.5,Boolean
TT122Ap.PV,DB187,R9,Float
```

**Address format:**
- `DB64,X0.4` → DB block 64, Boolean at byte 0, bit 4
- `DB94,R2` → DB block 94, Float (REAL) at byte 2
- `DB189,D0` → DB block 189, DWORD at byte 0
- `DB221,W5` → DB block 221, WORD at byte 5

---

## 🎯 Usage Examples

### Example 1: Process First 100 Packets
```bash
python s7comm_parser.py --pcap capture.pcapng --sensors sensors.csv --max-packets 100
```

### Example 2: Process All Packets
```bash
python s7comm_parser.py --pcap capture.pcapng --sensors sensors.csv
```

### Example 3: Filter by Time Range
```bash
python s7comm_parser.py --pcap capture.pcapng --sensors sensors.csv \
    --start-time "2023-06-13 15:03:43" \
    --end-time "2023-06-13 15:03:45"
```

### Example 4: Custom Output File
```bash
python s7comm_parser.py --pcap capture.pcapng --sensors sensors.csv \
    --output my_results.csv --max-packets 50
```

### Example 5: Custom tshark Path (if Wireshark not in default location)
```bash
python s7comm_parser.py --pcap capture.pcapng --sensors sensors.csv \
    --tshark-path "D:\Tools\Wireshark\tshark.exe"
```

---

## 📊 Output Format

The script generates a CSV file with the following columns:

| Column | Description | Example |
|--------|-------------|---------|
| `timestamp` | When the request was sent | `Jun 13, 2023 15:03:43.997439000` |
| `frame_number` | Request packet frame number | `1` |
| `response_frame` | Response packet frame number | `2` |
| `pdu_reference` | PDU reference linking request/response | `5921` |
| `db_number` | DB block number | `94` |
| `sensor_tag` | Sensor name from mapping CSV | `PT115_1p.PV` |
| `address` | Full PLC address (from CSV) | `DB189,R9` |
| `data_type` | Data type | `Float`, `Boolean`, `Long`, etc. |
| `value` | Decoded sensor value | `0.946`, `True`, `34.87`, etc. |
| `db_byte_offset` | Byte offset within DB block | `9` |
| `db_bit_offset` | Bit offset within byte (for Booleans) | `4` |

**Sample output:**
```csv
timestamp,frame_number,response_frame,pdu_reference,db_number,sensor_tag,data_type,value,byte_offset,bit_offset
"Jun 13, 2023 15:03:43.997",1,2,5921,189,PT115_1p.PV,Float,0.946,9,0
"Jun 13, 2023 15:03:43.997",1,2,5921,94,SOV407p.Ack,Boolean,False,16,7
"Jun 13, 2023 15:03:43.997",1,2,5921,187,TT122Ap.PV,Float,34.87,9,0
```

---

## ⚙️ Command-Line Options

| Option | Required | Default | Description |
|--------|----------|---------|-------------|
| `--pcap` | ✅ Yes | - | Path to PCAP file |
| `--sensors` | ✅ Yes | - | Path to sensor mapping CSV |
| `--output` | No | `s7comm_sensor_values.csv` | Output CSV filename |
| `--max-packets` | No | All packets | Maximum number of request packets to process |
| `--start-time` | No | No filter | Start time filter (format: `"YYYY-MM-DD HH:MM:SS"`) |
| `--end-time` | No | No filter | End time filter (format: `"YYYY-MM-DD HH:MM:SS"`) |
| `--tshark-path` | No | `C:\Program Files\Wireshark\tshark.exe` | Custom path to tshark executable |

---

## 🔍 How It Works

1. **Extract S7comm fields** from PCAP using tshark (Wireshark's CLI tool)
2. **Match request-response pairs** by PDU reference
3. **Parse sensor addresses** from the mapping CSV
4. **Decode sensor values** from response data based on data type
5. **Output to CSV** with timestamp, sensor name, and decoded value

### Protocol Details
- **S7comm protocol:** Siemens S7 communication protocol (port 102)
- **Packet types:** 
  - Request (ROSCTR=1, Function=0x04 Read Var)
  - Response (ROSCTR=3 Ack_Data)
- **Data encoding:** Big-endian byte order (IEEE 754 for floats)

---

## 📈 Typical Workflow

```
1. Capture traffic with Wireshark
   └─> Save as .pcapng file
   
2. Prepare sensor mapping CSV
   └─> List all sensor tags with addresses
   
3. Run parser
   └─> python s7comm_parser.py --pcap capture.pcapng --sensors sensors.csv
   
4. Analyze output CSV
   └─> Load into Excel, Python, or analysis tool
   └─> Analyze periodicity, trends, anomalies
```

---

## 🐛 Troubleshooting

### Error: "tshark not found"
**Solution:** Install Wireshark or specify path with `--tshark-path`

### Error: "No Read Var requests found"
**Possible causes:**
- PCAP doesn't contain S7comm traffic
- Time filter excludes all packets
- Wrong PCAP file

**Solution:** Open PCAP in Wireshark and filter by `s7comm` to verify

### Sensor values showing as `None`
**Possible causes:**
- Incorrect address format in CSV
- Wrong data type specified
- Data length mismatch

**Solution:** Verify sensor addresses match PLC configuration

### Processing is slow
**Solution:** Use `--max-packets` to limit processing or add time filters

---

## 📚 Additional Resources

- **Wireshark S7comm Reference:** https://www.wireshark.org/docs/dfref/s/s7comm.html
- **S7comm Protocol Details:** See `WIRESHARK_S7COMM_REFERENCE.md`

---

## 📝 Example Session

```bash
$ python s7comm_parser.py --pcap 1031_packets_s7comm.pcapng --sensors siemens_tag_address.csv --max-packets 100

================================================================================
S7COMM PARSER - Extract Sensor Values from PCAP
================================================================================

Extracting S7comm fields from 1031_packets_s7comm.pcapng...
Using tshark: C:\Program Files\Wireshark\tshark.exe
Extracted 1031 S7comm packets

Loading sensor mapping from siemens_tag_address.csv...
Loaded 6356 sensor definitions

================================================================================
PROCESSING FIRST 100 REQUEST PACKETS
================================================================================

Found 516 Read Var requests
Processing first 100 requests...

Extracted 8916 sensor readings

Saved to: s7comm_sensor_values.csv

Summary:
  Total readings: 8916
  Unique sensors: 3355
  Unique timestamps: 100
  Time range: Jun 13, 2023 15:03:43.997 to Jun 13, 2023 15:03:44.402

================================================================================
PROCESSING COMPLETE
================================================================================
```

---

## 👥 For Colleagues

### What You Need:
1. ✅ Your PCAP file (network capture)
2. ✅ Sensor mapping CSV (sensor names → addresses)
3. ✅ Wireshark installed

### What You Get:
📊 CSV file with decoded sensor values over time

### Quick Command:
```bash
python s7comm_parser.py --pcap YOUR_FILE.pcapng --sensors YOUR_SENSORS.csv --max-packets 100
```

**That's it!** The output CSV is ready for analysis in Excel, Python, or any data analysis tool.

---

## 📄 License

Internal tool for industrial control system analysis.
