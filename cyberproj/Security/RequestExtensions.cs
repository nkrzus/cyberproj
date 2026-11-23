namespace cyberproj.Security;

public static class RequestExtensions
{
    /// <summary>Adres IP klienta. Uwaga: za reverse proxy trzeba skonfigurować ForwardedHeaders.</summary>
    public static string ClientIp(this HttpContext ctx)
    {
        var ip = ctx.Connection.RemoteIpAddress;
        if (ip == null) return "unknown";
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        return ip.ToString();
    }
}
