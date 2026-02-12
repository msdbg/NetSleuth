namespace NetSleuth.Core.Models;

public record Ja3Fingerprint
{
    
    public string Ja3String { get; init; } = string.Empty;
    
    
    public string Hash { get; init; } = string.Empty;
    
    public string SourceIp { get; init; } = string.Empty;
    public string DestinationIp { get; init; } = string.Empty;
}