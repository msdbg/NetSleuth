using System.Text.Json.Serialization;
using NetSleuth.Core.Interfaces;
using NetSleuth.Core.Models;

namespace NetSleuth.Infrastructure.Serialization;


[JsonSerializable(typeof(List<PipeResult>))]
[JsonSerializable(typeof(List<Ja3Fingerprint>))]
public partial class AppJsonContext : JsonSerializerContext
{
}
