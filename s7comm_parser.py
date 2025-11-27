#!/usr/bin/env python3
"""
S7comm Parser - Extract Sensor Values from S7comm PCAP Files
=============================================================

Extracts sensor values from S7comm network captures (PCAP files)
using tshark (Wireshark's command-line tool) and outputs to CSV.

Requirements:
- Wireshark/tshark installed
- Python 3.7+
- pandas library

Usage:
    python s7comm_parser.py --pcap <pcap_file> --sensors <csv_file> [options]

Example:
    python s7comm_parser.py --pcap capture.pcapng --sensors sensors.csv --max-packets 100
"""

import subprocess
import pandas as pd
import struct
import argparse
from io import StringIO
from pathlib import Path
from datetime import datetime

# ====================================================================================
# CONFIGURATION
# ====================================================================================

# Path to tshark executable
TSHARK_PATH = r"C:\Program Files\Wireshark\tshark.exe"

# ====================================================================================
# HELPER FUNCTIONS
# ====================================================================================

def decode_sensor_value(data_hex, sensor, byte_offset, bit_offset):
    """
    Decode a sensor value from hex string data.
    
    Args:
        data_hex: Hex string like "21000000000200000000000000000006000a"
        sensor: Sensor row from DataFrame with 'Data Type' column
        byte_offset: Byte offset within the data
        bit_offset: Bit offset (for Boolean types)
    
    Returns:
        Decoded value (bool, float, int, etc.) or None on error
    """
    if not data_hex or pd.isna(data_hex):
        return None
    
    # Convert hex string to bytes
    try:
        data_bytes = bytes.fromhex(data_hex)
    except ValueError:
        return None
    
    data_type = sensor['Data Type']
    
    try:
        if data_type == 'Boolean':
            if byte_offset >= len(data_bytes):
                return None
            byte_val = data_bytes[byte_offset]
            return bool(byte_val & (1 << bit_offset))
        
        elif data_type == 'Float':
            if byte_offset + 4 > len(data_bytes):
                return None
            val = struct.unpack('>f', data_bytes[byte_offset:byte_offset+4])[0]
            return val
        
        elif data_type == 'Long':
            if byte_offset + 4 > len(data_bytes):
                return None
            val = struct.unpack('>I', data_bytes[byte_offset:byte_offset+4])[0]
            return val
        
        elif data_type == 'Word':
            if byte_offset + 2 > len(data_bytes):
                return None
            val = struct.unpack('>H', data_bytes[byte_offset:byte_offset+2])[0]
            return val
        
        elif data_type == 'Int':
            if byte_offset + 2 > len(data_bytes):
                return None
            val = struct.unpack('>h', data_bytes[byte_offset:byte_offset+2])[0]
            return val
        
        elif data_type == 'Byte':
            if byte_offset >= len(data_bytes):
                return None
            return data_bytes[byte_offset]
        
    except (struct.error, IndexError):
        pass
    
    return None


def parse_address(addr):
    """
    Parse CSV address field like 'DB64,X0.4' into DB number, byte offset, bit offset.
    
    Args:
        addr: Address string from CSV
    
    Returns:
        Tuple of (db_num, byte_offset, bit_offset) or (None, None, None)
    """
    if pd.isna(addr) or not addr.startswith('DB'):
        return None, None, None
    
    parts = addr.split(',')
    if len(parts) != 2:
        return None, None, None
    
    # Extract DB number
    db_num = int(parts[0][2:])
    
    # Extract byte and bit offset
    addr_part = parts[1]
    if addr_part.startswith('X'):  # Boolean: X0.4
        byte_bit = addr_part[1:].split('.')
        byte_offset = int(byte_bit[0])
        bit_offset = int(byte_bit[1]) if len(byte_bit) > 1 else 0
    elif addr_part.startswith('D'):  # DWORD: D2
        byte_offset = int(addr_part[1:])
        bit_offset = 0
    elif addr_part.startswith('W'):  # WORD: W2
        byte_offset = int(addr_part[1:])
        bit_offset = 0
    elif addr_part.startswith('B'):  # BYTE: B2
        byte_offset = int(addr_part[1:])
        bit_offset = 0
    elif addr_part.startswith('I'):  # INT: I2
        byte_offset = int(addr_part[1:])
        bit_offset = 0
    elif addr_part.startswith('R'):  # REAL/Float: R2
        byte_offset = int(addr_part[1:])
        bit_offset = 0
    else:
        return None, None, None
    
    return db_num, byte_offset, bit_offset


# ====================================================================================
# MAIN EXTRACTION FUNCTION
# ====================================================================================

def extract_s7comm_with_tshark(pcap_file, tshark_path=TSHARK_PATH, start_time=None, end_time=None):
    """
    Extract S7comm fields from PCAP using tshark.
    
    Args:
        pcap_file: Path to PCAP file
        tshark_path: Path to tshark executable
        start_time: Optional start time filter (e.g., "2023-06-13 15:03:43")
        end_time: Optional end time filter (e.g., "2023-06-13 15:03:45")
    
    Returns:
        DataFrame with columns: frame.number, frame.time, ip.src, ip.dst,
        s7comm.header.rosctr, s7comm.header.pduref, s7comm.param.func,
        s7comm.param.itemcount, s7comm.param.item.db, 
        s7comm.param.item.address.byte, s7comm.param.item.address.bit,
        s7comm.param.item.length, s7comm.data.returncode, s7comm.resp.data
    """
    
    print(f"Extracting S7comm fields from {pcap_file}...")
    print(f"Using tshark: {tshark_path}")
    
    # Build display filter
    display_filter = 's7comm'
    if start_time and end_time:
        display_filter = f's7comm && frame.time >= "{start_time}" && frame.time <= "{end_time}"'
        print(f"Time filter: {start_time} to {end_time}")
    elif start_time:
        display_filter = f's7comm && frame.time >= "{start_time}"'
        print(f"Time filter: from {start_time}")
    elif end_time:
        display_filter = f's7comm && frame.time <= "{end_time}"'
        print(f"Time filter: until {end_time}")
    
    # tshark command to extract S7comm fields
    tshark_cmd = [
        tshark_path,
        '-r', pcap_file,
        '-Y', display_filter,  # Display filter with optional time range
        '-T', 'fields',  # Output as fields
        '-E', 'header=y',  # Include header row
        '-E', 'separator=/t',  # Tab-separated (will convert to CSV)
        '-E', 'quote=d',  # Quote fields with double quotes
        '-E', 'occurrence=a',  # Show all occurrences (for multiple items)
        # Fields to extract
        '-e', 'frame.number',
        '-e', 'frame.time',
        '-e', 'ip.src',
        '-e', 'ip.dst',
        '-e', 's7comm.header.rosctr',
        '-e', 's7comm.header.pduref',
        '-e', 's7comm.param.func',
        '-e', 's7comm.param.itemcount',
        '-e', 's7comm.param.item.db',
        '-e', 's7comm.param.item.address.byte',
        '-e', 's7comm.param.item.address.bit',
        '-e', 's7comm.param.item.length',
        '-e', 's7comm.data.returncode',
        '-e', 's7comm.data.transportsize',
        '-e', 's7comm.data.length',
        '-e', 's7comm.resp.data',
    ]
    
    # Run tshark
    result = subprocess.run(
        tshark_cmd,
        capture_output=True,
        text=True,
        encoding='utf-8'
    )
    
    if result.returncode != 0:
        print(f"ERROR running tshark: {result.stderr}")
        return None
    
    # Parse CSV output
    df = pd.read_csv(StringIO(result.stdout), sep='\t')
    
    print(f"Extracted {len(df)} S7comm packets")
    return df


# ====================================================================================
# MAIN SCRIPT
# ====================================================================================

if __name__ == "__main__":
    # Parse command-line arguments
    parser = argparse.ArgumentParser(
        description='Extract S7comm sensor values from PCAP files',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Process first 100 packets
  python s7comm_parser.py --pcap capture.pcapng --sensors sensors.csv --max-packets 100

  # Process all packets
  python s7comm_parser.py --pcap capture.pcapng --sensors sensors.csv

  # Process packets within a time range
  python s7comm_parser.py --pcap capture.pcapng --sensors sensors.csv \\
      --start-time "2023-06-13 15:03:43" --end-time "2023-06-13 15:03:45"

  # Custom output file
  python s7comm_parser.py --pcap capture.pcapng --sensors sensors.csv \\
      --output results.csv --max-packets 50
        """
    )
    
    parser.add_argument('--pcap', required=True, help='Path to PCAP file')
    parser.add_argument('--sensors', required=True, help='Path to sensor mapping CSV file')
    parser.add_argument('--output', default='s7comm_sensor_values.csv', 
                        help='Output CSV file (default: s7comm_sensor_values.csv)')
    parser.add_argument('--max-packets', type=int, default=None,
                        help='Maximum number of request packets to process (default: all)')
    parser.add_argument('--start-time', default=None,
                        help='Start time filter (e.g., "2023-06-13 15:03:43")')
    parser.add_argument('--end-time', default=None,
                        help='End time filter (e.g., "2023-06-13 15:03:45")')
    parser.add_argument('--tshark-path', default=TSHARK_PATH,
                        help=f'Path to tshark executable (default: {TSHARK_PATH})')
    
    args = parser.parse_args()
    
    pcap_file = args.pcap
    csv_file = args.sensors
    output_csv = args.output
    max_packets = args.max_packets
    start_time = args.start_time
    end_time = args.end_time
    tshark_path = args.tshark_path
    
    print("=" * 80)
    print("S7COMM PARSER - Extract Sensor Values from PCAP")
    print("=" * 80)
    print()
    
    # Check if tshark exists
    if not Path(tshark_path).exists():
        print(f"ERROR: tshark not found at {tshark_path}")
        print("Please install Wireshark or update --tshark-path")
        exit(1)
    
    # Check if input files exist
    if not Path(pcap_file).exists():
        print(f"ERROR: PCAP file not found: {pcap_file}")
        exit(1)
    
    if not Path(csv_file).exists():
        print(f"ERROR: Sensor CSV file not found: {csv_file}")
        exit(1)
    
    # Extract S7comm fields using tshark
    s7_df = extract_s7comm_with_tshark(pcap_file, tshark_path, start_time, end_time)
    
    if s7_df is None or len(s7_df) == 0:
        print("No S7comm packets found!")
        exit(1)
    
    print(f"\nFirst few rows:")
    print(s7_df.head())
    
    # Load sensor mapping
    print(f"\nLoading sensor mapping from {csv_file}...")
    sensors_df = pd.read_csv(csv_file)
    
    # Parse addresses
    sensors_df[['DB Block Number', 'Byte offset', 'Bit']] = sensors_df['Address'].apply(
        lambda x: pd.Series(parse_address(x))
    )
    
    print(f"Loaded {len(sensors_df)} sensor definitions")
    
    # ====================================================================================
    # PROCESS ALL REQUEST-RESPONSE PAIRS AND EXTRACT SENSOR VALUES
    # ====================================================================================
    
    print("\n" + "=" * 80)
    if max_packets:
        print(f"PROCESSING FIRST {max_packets} REQUEST PACKETS")
    else:
        print("PROCESSING ALL REQUEST PACKETS")
    print("=" * 80)
    
    # Find all request-response pairs
    requests = s7_df[(s7_df['s7comm.header.rosctr'] == 1) & 
                     (s7_df['s7comm.param.func'] == '0x04')]
    
    print(f"\nFound {len(requests)} Read Var requests")
    
    # Limit to first max_packets if specified
    if max_packets:
        requests = requests.head(max_packets)
        print(f"Processing first {len(requests)} requests...")
    else:
        print(f"Processing all {len(requests)} requests...")
    
    # Store all sensor readings
    all_readings = []
    
    for idx, req in requests.iterrows():
        pduref = req['s7comm.header.pduref']
        req_frame = req['frame.number']
        req_time = req['frame.time']
        
        # Find matching response
        responses = s7_df[(s7_df['s7comm.header.rosctr'] == 3) & 
                          (s7_df['s7comm.header.pduref'] == pduref)]
        
        if len(responses) == 0:
            continue
        
        resp = responses.iloc[0]
        resp_frame = resp['frame.number']
        
        # Parse request items
        if pd.isna(req['s7comm.param.item.db']):
            continue
        
        dbs = str(req['s7comm.param.item.db']).split(',')
        bytes_addrs = str(req['s7comm.param.item.address.byte']).split(',')
        bit_addrs = str(req['s7comm.param.item.address.bit']).split(',')
        lengths = str(req['s7comm.param.item.length']).split(',')
        
        # Parse response items
        if pd.isna(resp['s7comm.data.returncode']):
            continue
        
        return_codes = str(resp['s7comm.data.returncode']).split(',')
        resp_data = str(resp['s7comm.resp.data']).split(',') if pd.notna(resp.get('s7comm.resp.data')) else []
        
        # Process each item
        for i, return_code in enumerate(return_codes):
            if return_code.lower() not in ('0xff', 'ff'):  # Skip errors
                continue
            
            if i >= len(dbs) or i >= len(resp_data):
                continue
            
            db_num = int(dbs[i])
            byte_addr = int(bytes_addrs[i])
            bit_addr = int(bit_addrs[i])
            data_hex = resp_data[i]
            data_len = int(lengths[i])
            
            # Find matching sensors
            matching_sensors = sensors_df[
                (sensors_df['DB Block Number'] == db_num) &
                (sensors_df['Byte offset'] >= byte_addr) &
                (sensors_df['Byte offset'] < byte_addr + data_len)
            ]
            
            # Decode each sensor value
            for _, sensor in matching_sensors.iterrows():
                sens_byte = sensor['Byte offset'] - byte_addr
                sens_bit = sensor['Bit']
                value = decode_sensor_value(data_hex, sensor, sens_byte, sens_bit)
                
                if value is not None:
                    all_readings.append({
                        'timestamp': req_time,
                        'frame_number': req_frame,
                        'response_frame': resp_frame,
                        'pdu_reference': pduref,
                        'db_number': db_num,
                        'sensor_tag': sensor['Tag Name'],
                        'address': sensor['Address'],
                        'data_type': sensor['Data Type'],
                        'value': value,
                        'db_byte_offset': sensor['Byte offset'],
                        'db_bit_offset': sensor['Bit'],
                    })
    
    # Create DataFrame and save to CSV
    print(f"\nExtracted {len(all_readings)} sensor readings")
    
    if len(all_readings) > 0:
        readings_df = pd.DataFrame(all_readings)
        readings_df.to_csv(output_csv, index=False)
        print(f"\nSaved to: {output_csv}")
        print(f"\nFirst 10 rows:")
        print(readings_df.head(10))
        print(f"\nSummary:")
        print(f"  Total readings: {len(readings_df)}")
        print(f"  Unique sensors: {readings_df['sensor_tag'].nunique()}")
        print(f"  Unique timestamps: {readings_df['timestamp'].nunique()}")
        print(f"  Time range: {readings_df['timestamp'].min()} to {readings_df['timestamp'].max()}")
    else:
        print("\nNo sensor readings extracted!")
    
    print("\n" + "=" * 80)
    print("PROCESSING COMPLETE")
    print("=" * 80)
