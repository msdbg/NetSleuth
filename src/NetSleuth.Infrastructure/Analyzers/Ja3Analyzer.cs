using Microsoft.Extensions.Logging;
using NetSleuth.Core.Interfaces;
using NetSleuth.Core.Models;

namespace NetSleuth.Infrastructure.Analyzers;

public class Ja3Analyzer : IPacketAnalyzer
{
    private readonly ILogger<Ja3Analyzer> _logger;
    private readonly IBeaconDetector _beaconDetector;

    
    private readonly Dictionary<string, List<long>> _flowTimestamps = new();

    public Ja3Analyzer(ILogger<Ja3Analyzer> logger, IBeaconDetector beaconDetector)
    {
        _logger = logger;
        _beaconDetector = beaconDetector;
    }

    public IEnumerable<Ja3Fingerprint> AnalyzePcap(string filePath)
    {
        var results = new List<Ja3Fingerprint>();
        _flowTimestamps.Clear();

        if (!File.Exists(filePath))
        {
            _logger.LogError("File not found: {Path}", filePath);
            return results;
        }

        byte[] fileBytes;
        try
        {
            fileBytes = File.ReadAllBytes(filePath);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to read PCAP file");
            return results;
        }

        var span = new ReadOnlySpan<byte>(fileBytes);
        int cursor = 24; 

        while (cursor < span.Length)
        {
            if (cursor + 16 > span.Length) 
                break;

           
            uint tsSec = BitConverter.ToUInt32(fileBytes, cursor);
            
            uint tsUsec = BitConverter.ToUInt32(fileBytes, cursor + 4);
            
            uint packetLen = BitConverter.ToUInt32(fileBytes, cursor + 8);

            
            long timestamp = (long)tsSec * 1_000_000 + tsUsec;

            cursor += 16; 
            if (cursor + packetLen > span.Length) 
                break;

            var packetData = span.Slice(cursor, (int)packetLen);


            if (packetData.Length >= 34)
            {
                
                if ((packetData[14] >> 4) == 4)
                {
                    var srcIp = $"{packetData[26]}.{packetData[27]}.{packetData[28]}.{packetData[29]}";
                    var dstIp = $"{packetData[30]}.{packetData[31]}.{packetData[32]}.{packetData[33]}";
                    string flowKey = $"{srcIp}->{dstIp}";

                    if (!_flowTimestamps.ContainsKey(flowKey))
                    {
                        _flowTimestamps[flowKey] = new List<long>();
                    }
                    _flowTimestamps[flowKey].Add(timestamp);
                }
            }

            
            if (TlsParser.TryParseClientHello(packetData, out var fingerprint))
            {
                results.Add(fingerprint!);
            }

            cursor += (int)packetLen;
        }

        
        foreach (var flow in _flowTimestamps)
        {
            var parts = flow.Key.Split("->");
            if (parts.Length != 2) 
                continue;

            var analysis = _beaconDetector.AnalyzeFlow(parts[0], parts[1], flow.Value);

            
            if (analysis.Score > 0.85)
            {
                _logger.LogWarning("BEACON DETECTED: {Src} -> {Dst} | Score: {Score:F2} | Interval: {Int:F1}s | Pkts: {Count}",
                    analysis.SourceIp, analysis.DestinationIp, analysis.Score, analysis.AverageInterval, analysis.PacketCount);
            }
        }

        return results;
    }
}