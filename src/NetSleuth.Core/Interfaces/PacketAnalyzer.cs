using NetSleuth.Core.Models;

namespace NetSleuth.Core.Interfaces;

public interface IPacketAnalyzer
{
    
    IEnumerable<Ja3Fingerprint> AnalyzePcap(string filePath);
}