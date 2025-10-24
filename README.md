# SMB Packet Detector (with optional YARA rules)

This small tool scans a pcap/pcapng capture for SMB (SMB1/SMB2/3) packets
using pyshark and can optionally scan packet payloads with YARA rules.

Quick start

1. Create a virtual environment and install requirements:

```powershell
python -m venv .venv; .\.venv\Scripts\Activate.ps1; pip install -r requirements.txt
```

Note: Installing `yara-python` on Windows can require a C compiler or
pre-built wheels. If installation fails, you can still run the tool without
YARA scanning.

2. Run the script:

```powershell
python smb.py path\to\capture.pcap --yara rules\smb_rules.yar
```

If `--yara` is omitted the script will still analyze SMB packets but won't
perform YARA scanning.

Files
- `smb.py` - main analyzer (accepts `--yara` option)
- `rules/smb_rules.yar` - example YARA rule file
- `requirements.txt` - packages used by the project

Tips
- If YARA rules aren't matching, try extracting payloads with tshark directly
  to inspect the raw hex or text. Pyshark field names are sometimes different
  depending on tshark/wireshark versions.
