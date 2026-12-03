using System;
using System.Runtime.Serialization;

namespace EvlWatcher.WCF.DTO
{
    /// <summary>A banned address with what the service knows about the ban. Times are UTC; null means unknown (or, for BannedUntil, permanent).</summary>
    [DataContract]
    public class BannedAddressDTO
    {
        [DataMember]
        public string Address { get; set; }
        [DataMember]
        public DateTime? BannedSince { get; set; }
        [DataMember]
        public DateTime? BannedUntil { get; set; }
        [DataMember]
        public int? Strikes { get; set; }
        [DataMember]
        public int? Attempts { get; set; }
        [DataMember]
        public string Rules { get; set; }
    }
}
