using System.Text.Json.Serialization;
using NetSleuth.Core.Interfaces;
using NetSleuth.Core.Models;

namespace NetSleuth.Infrastructure.Serialization;

// This tells the compiler: "Write the serialization code for PipeResult right now, don't figure it out later."
[JsonSerializable(typeof(List<PipeResult>))]
[JsonSerializable(typeof(List<Ja3Fingerprint>))]
public partial class AppJsonContext : JsonSerializerContext
{
}