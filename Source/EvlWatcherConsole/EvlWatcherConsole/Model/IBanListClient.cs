using System.Net;

namespace EvlWatcherConsole.Model
{
    /// <summary>The service operations behind the row buttons of the ban lists and the whitelist.</summary>
    public interface IBanListClient
    {
        void RemoveTemporaryBan(IPAddress address);

        void AddPermanentIPBan(IPAddress address);

        void AddPermanentIPBans(IPAddress[] addresses);

        void RemovePermanentIPBan(IPAddress address);

        void AddWhiteListEntry(string pattern);

        void RemoveWhiteListEntry(string pattern);
    }
}
