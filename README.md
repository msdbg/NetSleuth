

---

# NetSleuth

NetSleuth is a Native AOT Network forensics tool for incident response and threat hunting on Windows endpoints. 
It requires **zero external dependencies**, requiring no installed .NET Runtime or third-party libraries on the target machine.

NetSleuth focuses on three primary forensic domains:
- **Named Pipe Enumeration:** Detection of lateral movement channels (Cobalt Strike, Metasploit) via direct Win32 API inspection.
- **JA3 Fingerprinting:** Extraction of SSL/TLS client fingerprints from PCAP files to identify C2 agents.
- **Beacon Detection:** Statistical analysis (Jitter/Entropy) of packet timing to detect automated C2 heartbeats.

## Architecture
- **Runtime:** Native AOT (Ahead-of-Time) compiled to a standalone x64 Windows executable.
- **Dependencies:** None. The binary is statically linked.
- **Memory Safety:** Utilizes `Span<byte>` and `ReadOnlySequence<T>` for zero-allocation packet parsing, mitigating buffer overflow risks common in C/C++ parsers.
- **Win32 Interop:** Uses direct P/Invoke calls to `kernel32.dll` for pipe enumeration, bypassing higher-level .NET abstractions that may hide system pipes.

## Capabilities

### 1. Named Pipe Forensics (scan)
Scans the Windows Object Manager specifically for Named Pipes (`\\.\pipe\*`). It applies heuristic analysis to identify pipes associated with known C2 frameworks.

![alt text](basic-scan.png)
**Detections:**
- **Cobalt Strike SMB Beacons:** Regex matching for default patterns like `msagent_##` and `postex_##`.
- **High Entropy Names:** Flags pipes with random hex strings (e.g., `5a8f12c9`) often used by malleable C2 profiles.
- **Anomalous Ownership:** *(Planned)* Checks for user-owned pipes running in SYSTEM processes.

### 2. Network Forensics (analyze)
Parses PCAP files (standard libpcap format) to extract forensic artifacts from the network layer.

![alt text](pcap-analysis.png)
**JA3 Fingerprinting:**
- Parses the TLS ClientHello packet.
- Extracts Decimal values for: SSLVersion, Cipher, SSLExtension, EllipticCurve, EllipticCurvePointFormat.
- Ignores GREASE values to ensure fingerprint stability (RFC 8701).
- Outputs the raw JA3 string and MD5 hash for threat intelligence correlation.

**Beacon Detection (Jitter Analysis):**
- Extracts timestamps for every unique TCP/IP flow (SrcIP -> DstIP).
- Calculates the Inter-Arrival Time (IAT) between packets.
- Computes a Beacon Score (0.0 - 1.0) based on the variance (Jitter) of the IAT.
  - **Score > 0.85:** Indicates a high probability of automated C2 beaconing.
  - **Score < 0.50:** Indicates human behavior (browsing, random activity).

## Usage

### Build from Source
**Prerequisites:** .NET 8.0 SDK, Visual Studio Build Tools (C++ Desktop Workload).

```bash
git clone https://github.com/msdbg/NetSleuth.git
cd NetSleuth

# Compile Native AOT Binary
dotnet publish src/NetSleuth.CLI/NetSleuth.CLI.csproj -c Release -r win-x64 -o ./build
```

### Operational Commands

**1. Scan Local Pipes**
Run on a live endpoint to check for persistence mechanisms.

```bash
# Standard Output (Human Readable)
.\NetSleuth.exe scan

# JSON Output (SIEM Ingestion)
.\NetSleuth.exe scan --json
```

**2. Analyze PCAP File**
Process a packet capture to identify C2 traffic.

```bash
# Analyze capture and output raw JSON for all detected flows
.\NetSleuth.exe analyze --input traffic.pcap --json

# Analyze and print alerts to console
.\NetSleuth.exe analyze --input malware_sample.pcap
```

## Technical Details
- **P/Invoke Strategy:** NetSleuth uses `FindFirstFile` / `FindNextFile` from `kernel32.dll` rather than `System.IO.Directory`.This ensures visibility into pipes that might be filtered by high-level managed APIs.
- **TLS Parsing:** The parser is implemented using `System.Buffers.Binary.BinaryPrimitives` to read BigEndian network bytes directly from stack memory. It contains defensive bounds checking to prevent crashes on truncated or malformed packets.
- **Serialization:** Uses C# Source Generators (`JsonSerializerContext`) to enable JSON serialization without Reflection, preserving AOT compatibility and reducing binary size.

## License
MIT License