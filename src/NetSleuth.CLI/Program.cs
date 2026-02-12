using System.CommandLine;
using System.CommandLine.Builder;
using System.CommandLine.Hosting;
using System.CommandLine.Invocation;
using System.CommandLine.Parsing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Serilog;
using System.Text.Json;
using NetSleuth.Core.Interfaces;
using NetSleuth.Infrastructure.Win32;
using NetSleuth.Infrastructure.Analyzers;
using NetSleuth.Infrastructure.Serialization;

class Program
{
    static async Task<int> Main(string[] args)
    {
        Log.Logger = new LoggerConfiguration()
            .MinimumLevel.Information()
            .WriteTo.Console()
            .CreateLogger();

        try
        {
            var rootCommand = new RootCommand("NetSleuth: Production Security Tool");

            
            var scanCommand = new Command("scan", "Scans for suspicious named pipes");
            var jsonOption = new Option<bool>("--json", "Output results as raw JSON");
            scanCommand.AddOption(jsonOption);
            rootCommand.AddCommand(scanCommand);

            
            var analyzeCommand = new Command("analyze", "Extracts JA3 fingerprints and detects C2 beacons");
            var inputOption = new Option<string>("--input", "Path to .pcap file") { IsRequired = true };
            analyzeCommand.AddOption(inputOption);
            analyzeCommand.AddOption(jsonOption);
            rootCommand.AddCommand(analyzeCommand);

            var parser = new CommandLineBuilder(rootCommand)
                .UseHost(_ => Host.CreateDefaultBuilder(args), host =>
                {
                    host.ConfigureServices(services =>
                    {
                        services.AddSingleton<IPipeEnumerator, NativePipeEnumerator>();
                        
                        
                        services.AddSingleton<IPacketAnalyzer, Ja3Analyzer>();
                        services.AddSingleton<IBeaconDetector, BeaconDetector>();
                    })
                    .UseSerilog();
                })
                .UseDefaults()
                .Build();

            
            scanCommand.SetHandler(async (InvocationContext context) =>
            {
                bool useJson = context.ParseResult.GetValueForOption(jsonOption);
                var host = context.GetHost();
                var enumerator = host.Services.GetRequiredService<IPipeEnumerator>();
                var logger = host.Services.GetRequiredService<Microsoft.Extensions.Logging.ILogger<Program>>();

                if (!useJson) 
                    logger.LogInformation("Starting Pipe Enumeration...");
                
                var results = enumerator.ScanPipes();

                if (useJson)
                {
                    var json = JsonSerializer.Serialize(results, AppJsonContext.Default.ListPipeResult);
                    Console.WriteLine(json);
                }
                else
                {
                    foreach (var pipe in results.Where(x => x.IsSuspicious))
                    {
                        logger.LogWarning("ALERT: {Reason} at {Name}", pipe.Reason, pipe.Name);
                    }
                    logger.LogInformation("Scan Complete. Found {Count} pipes.", results.Count());
                }
                
                await Task.CompletedTask;
            });

            
            analyzeCommand.SetHandler(async (InvocationContext context) =>
            {
                string inputPath = context.ParseResult.GetValueForOption(inputOption)!;
                bool useJson = context.ParseResult.GetValueForOption(jsonOption);
                
                var host = context.GetHost();
                var analyzer = host.Services.GetRequiredService<IPacketAnalyzer>();
                var logger = host.Services.GetRequiredService<Microsoft.Extensions.Logging.ILogger<Program>>();

                if (!useJson) 
                    logger.LogInformation("Analyzing PCAP for JA3 and Beacons: {Path}", inputPath);

                
                var fingerprints = analyzer.AnalyzePcap(inputPath).ToList();

                if (useJson)
                {
                    var json = JsonSerializer.Serialize(fingerprints, AppJsonContext.Default.ListJa3Fingerprint);
                    Console.WriteLine(json);
                }
                else
                {
                    foreach (var fp in fingerprints)
                    {
                        logger.LogInformation("JA3: {Hash} | Src: {Src}", fp.Hash, fp.SourceIp);
                    }
                    logger.LogInformation("Analysis Complete. Processed {Count} TLS handshakes.", fingerprints.Count);
                }
                
                await Task.CompletedTask;
            });

            return await parser.InvokeAsync(args);
        }
        catch (Exception ex)
        {
            Log.Fatal(ex, "Application crashed unexpectedly");
            return 1;
        }
        finally
        {
            Log.CloseAndFlush();
        }
    }
}