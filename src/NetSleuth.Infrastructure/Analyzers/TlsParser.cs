using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using NetSleuth.Core.Models;

namespace NetSleuth.Infrastructure.Analyzers;

public static class TlsParser
{
    private static readonly HashSet<ushort> GreaseValues = new()
    {
        0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A,
        0x8A8A, 0x9A9A, 0xAAAA, 0xBABA, 0xCACA, 0xDADA, 0xEAEA, 0xFAFA
    };

    public static bool TryParseClientHello(ReadOnlySpan<byte> packet, out Ja3Fingerprint? result)
    {
        result = null;

        
        if (packet.Length < 40) 
            return false;

        try
        {
            
            var ipPacket = packet.Slice(14);

            
            if (ipPacket.Length < 20) 
                return false;
            byte versionAndLen = ipPacket[0];
            int ipHeaderLen = (versionAndLen & 0x0F) * 4;
            
            byte protocol = ipPacket[9];
            if (protocol != 6) 
                return false; 

            var srcIpBytes = ipPacket.Slice(12, 4);
            var dstIpBytes = ipPacket.Slice(16, 4);
            string srcIp = $"{srcIpBytes[0]}.{srcIpBytes[1]}.{srcIpBytes[2]}.{srcIpBytes[3]}";
            string dstIp = $"{dstIpBytes[0]}.{dstIpBytes[1]}.{dstIpBytes[2]}.{dstIpBytes[3]}";

            
            if (ipPacket.Length < ipHeaderLen) 
                return false;
            var tcpPacket = ipPacket.Slice(ipHeaderLen);

            
            if (tcpPacket.Length < 20) 
                return false;
            int dataOffset = (tcpPacket[12] >> 4) * 4;
            
            
            if (tcpPacket.Length <= dataOffset) 
                return false;
            var tlsPayload = tcpPacket.Slice(dataOffset);

            
            
            if (tlsPayload.Length < 9) 
                return false;
            if (tlsPayload[0] != 0x16) 
                return false;
            if (tlsPayload[5] != 0x01) 
                return false;

            return ProcessClientHello(tlsPayload.Slice(5), srcIp, dstIp, out result);
        }
        catch
        {
            
            return false;
        }
    }

    private static bool ProcessClientHello(ReadOnlySpan<byte> handshake, string src, string dst, out Ja3Fingerprint? result)
    {
        result = null;
        var reader = new SequenceReader(handshake);

        

        
        if (!reader.TryAdvance(4)) 
            return false;

        
        if (!reader.TryRead(2, out var versionSpan)) 
            return false;
        ushort clientVersion = BinaryPrimitives.ReadUInt16BigEndian(versionSpan);

        
        if (!reader.TryAdvance(32)) 
            return false;

        
        if (!reader.TryRead(1, out var sessIdLenSpan)) 
            return false;
        byte sessionIdLen = sessIdLenSpan[0];
        if (!reader.TryAdvance(sessionIdLen)) 
            return false;

        
        if (!reader.TryRead(2, out var cipherLenSpan)) 
            return false;
        ushort cipherSuitesLen = BinaryPrimitives.ReadUInt16BigEndian(cipherLenSpan);
        if (!reader.TryRead(cipherSuitesLen, out var cipherData)) 
            return false;
        
        var cipherSuites = ParseGreaseFilteredList(cipherData);

        
        if (!reader.TryRead(1, out var compLenSpan)) 
            return false;
        byte compressionLen = compLenSpan[0];
        if (!reader.TryAdvance(compressionLen)) 
            return false;

        
        if (reader.Remaining < 2)
        {
            
            result = CreateResult(clientVersion, cipherSuites, "", "", "", src, dst);
            return true;
        }

        if (!reader.TryRead(2, out var extLenSpan)) 
            return false;
        ushort extensionsLen = BinaryPrimitives.ReadUInt16BigEndian(extLenSpan);
        
        if (!reader.TryRead(extensionsLen, out var extData)) 
            return false;
        var (extensions, curves, points) = ParseExtensions(extData);

        result = CreateResult(clientVersion, cipherSuites, extensions, curves, points, src, dst);
        return true;
    }

    private static Ja3Fingerprint CreateResult(ushort ver, string ciphers, string exts, string curves, string points, string src, string dst)
    {
        string ja3String = $"{ver},{ciphers},{exts},{curves},{points}";
        
        using var md5 = MD5.Create();
        var hashBytes = md5.ComputeHash(Encoding.ASCII.GetBytes(ja3String));
        string hash = Convert.ToHexString(hashBytes).ToLower();

        return new Ja3Fingerprint
        {
            Ja3String = ja3String,
            Hash = hash,
            SourceIp = src,
            DestinationIp = dst
        };
    }

    private static string ParseGreaseFilteredList(ReadOnlySpan<byte> data)
    {
        var sb = new StringBuilder();
        bool first = true;
        for (int i = 0; i < data.Length; i += 2)
        {
            
            if (i + 1 >= data.Length) 
                break;

            ushort val = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(i, 2));
            if (!GreaseValues.Contains(val))
            {
                if (!first) 
                    sb.Append('-');
                sb.Append(val);
                first = false;
            }
        }
        return sb.ToString();
    }

    private static (string, string, string) ParseExtensions(ReadOnlySpan<byte> data)
    {
        var extSb = new StringBuilder();
        string curves = "";
        string points = "";
        bool firstExt = true;

        int cursor = 0;
        while (cursor < data.Length)
        {
            
            if (cursor + 4 > data.Length) 
                break;

            ushort type = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(cursor, 2));
            ushort len = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(cursor + 2, 2));
            
            
            if (cursor + 4 + len > data.Length) 
                break;

            if (!GreaseValues.Contains(type))
            {
                if (!firstExt) 
                    extSb.Append('-');
                extSb.Append(type);
                firstExt = false;
            }

            if (type == 0x000a) // Elliptic Curves
            {
                
                if (len >= 2)
                {
                    var curveData = data.Slice(cursor + 6, len - 2);
                    curves = ParseGreaseFilteredList(curveData);
                }
            }
            else if (type == 0x000b)
            {
                
                if (len >= 1)
                {
                    var pointData = data.Slice(cursor + 5, len - 1);
                    var pList = new List<string>();
                    for (int i = 0; i < pointData.Length; i++) 
                        pList.Add(pointData[i].ToString());
                    points = string.Join("-", pList);
                }
            }

            cursor += 4 + len;
        }
        return (extSb.ToString(), curves, points);
    }

    
    private ref struct SequenceReader
    {
        private ReadOnlySpan<byte> _span;
        
        public SequenceReader(ReadOnlySpan<byte> span) 
        { 
            _span = span; 
        }
        
        public int Remaining => _span.Length;

        public bool TryAdvance(int count)
        {
            if (count > _span.Length) 
                return false;
            _span = _span.Slice(count);
            return true;
        }

        public bool TryRead(int count, out ReadOnlySpan<byte> result)
        {
            result = default;
            if (count > _span.Length) 
                return false;
            result = _span.Slice(0, count);
            _span = _span.Slice(count);
            return true;
        }
    }
}