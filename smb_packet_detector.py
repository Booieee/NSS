"""
SMB Packet Detector and Analyzer
This script analyzes network capture files and detects SMB traffic
"""

import pyshark
import sys
from datetime import datetime

class SMBPacketDetector:
    def __init__(self, capture_file):
        """Initialize the SMB packet detector"""
        self.capture_file = capture_file
        self.smb_packets = []
        self.smb1_count = 0
        self.smb2_count = 0
        
    def analyze_capture(self):
        """Analyze the capture file for SMB packets"""
        print(f"[*] Analyzing capture file: {self.capture_file}")
        print("[*] Looking for SMB packets...\n")
        
        try:
            # Open the capture file
            cap = pyshark.FileCapture(
                self.capture_file,
                display_filter='smb || smb2'
            )
            
            # Process each packet
            for packet in cap:
                self.process_packet(packet)
            
            cap.close()
            
            # Display summary
            self.display_summary()
            
        except FileNotFoundError:
            print(f"[!] Error: Capture file '{self.capture_file}' not found!")
        except Exception as e:
            print(f"[!] Error analyzing capture: {e}")
    
    def process_packet(self, packet):
        """Process individual SMB packet"""
        packet_info = {
            'number': packet.number,
            'time': packet.sniff_time,
            'src_ip': packet.ip.src if hasattr(packet, 'ip') else 'N/A',
            'dst_ip': packet.ip.dst if hasattr(packet, 'ip') else 'N/A',
            'protocol': None,
            'command': None,
            'filename': None
        }
        
        # Check for SMB1
        if hasattr(packet, 'smb'):
            self.smb1_count += 1
            packet_info['protocol'] = 'SMB1'
            
            # Extract SMB1 specific info
            if hasattr(packet.smb, 'cmd'):
                packet_info['command'] = packet.smb.cmd
            if hasattr(packet.smb, 'file'):
                packet_info['filename'] = packet.smb.file
                
        # Check for SMB2/3
        elif hasattr(packet, 'smb2'):
            self.smb2_count += 1
            packet_info['protocol'] = 'SMB2/3'
            
            # Extract SMB2 specific info
            if hasattr(packet.smb2, 'cmd'):
                packet_info['command'] = packet.smb2.cmd
            if hasattr(packet.smb2, 'filename'):
                packet_info['filename'] = packet.smb2.filename
        
        self.smb_packets.append(packet_info)
        self.display_packet_info(packet_info)
    
    def display_packet_info(self, info):
        """Display information about a single packet"""
        print(f"Packet #{info['number']}")
        print(f"  Time: {info['time']}")
        print(f"  Source IP: {info['src_ip']}")
        print(f"  Destination IP: {info['dst_ip']}")
        print(f"  Protocol: {info['protocol']}")
        
        if info['command']:
            print(f"  Command: {info['command']}")
        if info['filename']:
            print(f"  Filename: {info['filename']}")
        print("-" * 60)
    
    def display_summary(self):
        """Display summary statistics"""
        print("\n" + "=" * 60)
        print("SUMMARY")
        print("=" * 60)
        print(f"Total SMB packets detected: {len(self.smb_packets)}")
        print(f"SMB1 packets: {self.smb1_count}")
        print(f"SMB2/3 packets: {self.smb2_count}")
        
        if self.smb_packets:
            # Get unique IPs
            src_ips = set(p['src_ip'] for p in self.smb_packets)
            dst_ips = set(p['dst_ip'] for p in self.smb_packets)
            
            print(f"\nUnique source IPs: {len(src_ips)}")
            for ip in src_ips:
                print(f"  - {ip}")
            
            print(f"\nUnique destination IPs: {len(dst_ips)}")
            for ip in dst_ips:
                print(f"  - {ip}")
        print("=" * 60)
    
    def export_to_csv(self, output_file='smb_packets.csv'):
        """Export detected SMB packets to CSV"""
        import csv
        
        try:
            with open(output_file, 'w', newline='') as csvfile:
                fieldnames = ['packet_number', 'timestamp', 'source_ip', 
                             'destination_ip', 'protocol', 'command', 'filename']
                writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
                
                writer.writeheader()
                for packet in self.smb_packets:
                    writer.writerow({
                        'packet_number': packet['number'],
                        'timestamp': packet['time'],
                        'source_ip': packet['src_ip'],
                        'destination_ip': packet['dst_ip'],
                        'protocol': packet['protocol'],
                        'command': packet['command'],
                        'filename': packet['filename']
                    })
            
            print(f"\n[+] Results exported to {output_file}")
        except Exception as e:
            print(f"[!] Error exporting to CSV: {e}")


def main():
    """Main function"""
    print("=" * 60)
    print("SMB Packet Detector - PCAP File Analyzer")
    print("=" * 60)
    print()
    
    if len(sys.argv) < 2:
        print("Usage:")
        print("  python smb_packet_detector.py <capture_file.pcap>")
        print()
        print("Examples:")
        print("  python smb_packet_detector.py network_traffic.pcap")
        print("  python smb_packet_detector.py capture.pcapng")
        sys.exit(1)
    
    # Analyze capture file
    capture_file = sys.argv[1]
    
    # Check if file exists
    import os
    if not os.path.exists(capture_file):
        print(f"[!] Error: File '{capture_file}' not found!")
        sys.exit(1)
    
    # Check if file has valid extension
    valid_extensions = ['.pcap', '.pcapng', '.cap']
    if not any(capture_file.lower().endswith(ext) for ext in valid_extensions):
        print(f"[!] Warning: File does not have a recognized capture file extension")
        print(f"    Expected: {', '.join(valid_extensions)}")
        proceed = input("    Continue anyway? (y/n): ")
        if proceed.lower() != 'y':
            sys.exit(1)
    
    # Analyze the capture file
    detector = SMBPacketDetector(capture_file)
    detector.analyze_capture()
    
    # Ask if user wants to export
    if detector.smb_packets:
        export = input("\nExport results to CSV? (y/n): ")
        if export.lower() == 'y':
            detector.export_to_csv()


if __name__ == "__main__":
    main()
