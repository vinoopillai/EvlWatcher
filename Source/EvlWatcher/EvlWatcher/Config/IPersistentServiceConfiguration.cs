using EvlWatcher.DTOs;
using EvlWatcher.Logging;
using System.Collections.Generic;
using System.Linq;
using System.Net;

namespace EvlWatcher.Config
{
    public interface IPersistentServiceConfiguration
    {
        /// <summary>
        /// Messages at or above this level will we written to the Log.
        /// </summary>
        SeverityLevel LogLevel { get; set; }

        /// <summary>
        /// this is the interval the log files should be checked, in seconds
        /// </summary>
        int EventLogInterval { get; set; }

        /// <summary>
        /// whether the service refreshes the country data from the internet registries weekly (default true)
        /// </summary>
        bool CountryDataAutoUpdate { get; set; }

        /// <summary>
        /// this is the list of adresses which never get banned
        /// </summary>
        IQueryable<string> WhitelistPatterns { get; }

        /// <summary>
        /// this is the list of adresses which should always bebanned
        /// </summary>
        IQueryable<IPAddress> BlacklistAddresses { get; }

        /// <summary>
        /// details (date, strikes, attempts, rule) of the permanent bans, as copies; only for blacklisted addresses that have any
        /// </summary>
        IList<BanInfo> PermanentBanDetails { get; }

        /// <summary>
        /// all configured generic Tasks
        /// </summary>
        IQueryable<IPersistentTaskConfiguration> TaskConfigurations { get; }

        /// <summary>
        /// adds a pattern to the white list
        /// </summary>
        /// <param name="pattern"></param>
        /// <returns>true when a change to the whitelist was made</returns>
        bool AddWhiteListPattern(string pattern);

        /// <summary>
        /// removes a pattern from the white list
        /// </summary>
        /// <param name="pattern"></param>
        /// <returns>true when a change to the whitelist was made</returns>
        bool RemoveWhiteListPattern(string pattern);

        /// <summary>
        /// adds an ip to the blacklist
        /// </summary>
        /// <param name="address"></param>
        /// <returns>true when a change to the blacklist was made</returns>
        bool AddBlackListAddress(IPAddress address);

        /// <summary>
        /// adds an ip to the blacklist and stores its details (may be null) alongside
        /// </summary>
        /// <returns>true when a change to the blacklist was made</returns>
        bool AddBlackListAddress(IPAddress address, BanInfo details);

        /// <summary>
        /// removes an ip from the black list
        /// </summary>
        /// <param name="address"></param>
        /// <returns>true when a change to the blacklist was made</returns>
        bool RemoveBlackListAddress(IPAddress address);

        /// <summary>
        /// appends a new, inactive task with default values to the configuration
        /// </summary>
        /// <param name="taskName"></param>
        /// <returns>the loaded task configuration, to set its properties</returns>
        /// <exception cref="System.InvalidOperationException">a task with this name already exists</exception>
        IPersistentTaskConfiguration AddTask(string taskName);

        /// <summary>
        /// removes a task (used to roll back a half-saved new rule)
        /// </summary>
        /// <returns>true when a task was removed</returns>
        bool RemoveTask(string taskName);

        /// <summary>
        /// forced the configuration to be reloaded, in case of external changes.
        /// </summary>
        void Load();

        /// <summary>
        /// how many lines of console output will be provided by the wcf service (max)
        /// </summary>
        int ConsoleBackLog
        {
            get;set;
        }
    }
}
