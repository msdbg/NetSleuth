namespace NetSleuth.Core.Interfaces;

public interface IPipeEnumerator
{
    
    IEnumerable<PipeResult> ScanPipes();
}

public record PipeResult(string Name, bool IsSuspicious, string Reason);