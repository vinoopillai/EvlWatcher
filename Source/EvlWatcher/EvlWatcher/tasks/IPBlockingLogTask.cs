using System.Collections.Generic;
using System.Linq;
using System.Net;
using EvlWatcher.DTOs;

namespace EvlWatcher.Tasks
{
    /// <summary>
    /// this it the base class that should be used by log tasks that are able to block IPs
    /// </summary>
    public abstract class IPBlockingLogTask : LogTask
    {
        public abstract List<IPAddress> GetTempBanVictims();
        public abstract List<BanInfo> GetBanDetails();
        public abstract List<BanInfo> GetPermaBanVictimsWithDetails();
        public virtual List<IPAddress> GetPermaBanVictims() => GetPermaBanVictimsWithDetails().Select(b => b.Address).ToList();

        public abstract void Forget(IPAddress address);
    }
}
