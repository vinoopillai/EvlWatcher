using System;
using System.Net;

namespace EvlWatcher.DTOs
{
    /// <summary>What a rule knows about a banned address. Times are local; null means unknown (or, for Until, permanent).</summary>
    public sealed class BanInfo
    {
        public IPAddress Address { get; set; }
        public DateTime? BannedAt { get; set; }
        public DateTime? Until { get; set; }
        public int? Strikes { get; set; }
        public int? Attempts { get; set; }
        public string Rules { get; set; }
    }
}
