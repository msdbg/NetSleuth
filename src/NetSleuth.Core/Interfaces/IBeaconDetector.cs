namespace NetSleuth.Core.Interfaces;

public record BeaconResult
{
    public string SourceIp { get; init; } = "";
    public string DestinationIp { get; init; } = "";
    public double Score { get; init; }
    public double AverageInterval { get; init; } 
    public int PacketCount { get; init; }
}

public interface IBeaconDetector
{
    BeaconResult AnalyzeFlow(string src, string dst, List<long> timestamps);
}