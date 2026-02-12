using NetSleuth.Core.Interfaces;

namespace NetSleuth.Infrastructure.Analyzers;

public class BeaconDetector : IBeaconDetector
{
    public BeaconResult AnalyzeFlow(string src, string dst, List<long> timestamps)
    {
        
        if (timestamps.Count < 10)
        {
            return new BeaconResult { SourceIp = src, DestinationIp = dst, Score = 0.0 };
        }

        
        timestamps.Sort();

        
        var intervals = new List<double>();
        for (int i = 0; i < timestamps.Count - 1; i++)
        {
            
            double delta = (timestamps[i + 1] - timestamps[i]) / 1_000_000.0;

            
            if (delta > 0.01)
            {
                intervals.Add(delta);
            }
        }

        if (intervals.Count < 5)
            return new BeaconResult { SourceIp = src, DestinationIp = dst, Score = 0.0 };

        
        double avgInterval = intervals.Average();

        
        double totalDeviation = intervals.Sum(interval => Math.Abs(interval - avgInterval));
        double avgJitter = totalDeviation / intervals.Count;


        double score = 1.0 - (avgJitter / avgInterval);

        
        score = Math.Max(0.0, Math.Min(1.0, score));

        return new BeaconResult
        {
            SourceIp = src,
            DestinationIp = dst,
            Score = score,
            AverageInterval = avgInterval,
            PacketCount = timestamps.Count
        };
    }
}