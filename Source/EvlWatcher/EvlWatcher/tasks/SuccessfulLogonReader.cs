using System;
using System.Collections.Generic;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.Net;
using EvlWatcher.DTOs;
using EvlWatcher.Logging;

namespace EvlWatcher.Tasks
{
    /// <summary>
    /// Reads the recent successful RDP logons (Security 4624, logon type 10/7) from the Security log.
    /// </summary>
    internal sealed class SuccessfulLogonReader
    {
        #region Fields

        public static readonly TimeSpan Lookback = TimeSpan.FromHours(24);

        private readonly ILogger _logger;
        private readonly Func<string, IEnumerable<ExtractedEventRecord>> _readSecurityLog;
        private bool _warned;

        #endregion

        #region Constructor

        public SuccessfulLogonReader(ILogger logger, Func<string, IEnumerable<ExtractedEventRecord>> readSecurityLog = null)
        {
            _logger = logger;
            _readSecurityLog = readSecurityLog ?? ReadFromEventLog;
        }

        #endregion

        #region Public Methods

        public static string BuildQuery(TimeSpan lookback)
        {
            return "*[System[EventID=4624 and TimeCreated[timediff(@SystemTime) <= "
                + ((long)lookback.TotalMilliseconds).ToString(CultureInfo.InvariantCulture)
                + "]] and EventData[Data[@Name='LogonType']='10' or Data[@Name='LogonType']='7']]";
        }

        /// <summary>Latest successful logon time per address; empty (with one warning per instance) when the Security log cannot be read.</summary>
        public Dictionary<IPAddress, DateTime> Read()
        {
            try
            {
                return SuccessfulLogonParser.Collect(_readSecurityLog(BuildQuery(Lookback)));
            }
            catch (Exception e) when (e is EventLogNotFoundException || e is UnauthorizedAccessException || e is EventLogException)
            {
                if (!_warned)
                {
                    _warned = true;
                    _logger.Dump("Cannot read successful logons from the Security log: " + e.Message, SeverityLevel.Warning);
                }
                return new Dictionary<IPAddress, DateTime>();
            }
        }

        #endregion

        #region Private Methods

        private static IEnumerable<ExtractedEventRecord> ReadFromEventLog(string query)
        {
            var eventLogQuery = new EventLogQuery("Security", PathType.LogName, query)
            {
                ReverseDirection = true
            };

            using (var reader = new EventLogReader(eventLogQuery))
            {
                EventRecord r;
                while ((r = reader.ReadEvent()) != null)
                {
                    using (r)
                    {
                        if (!r.TimeCreated.HasValue)
                            continue;
                        yield return new ExtractedEventRecord { TimeCreated = r.TimeCreated.Value, Xml = r.ToXml() };
                    }
                }
            }
        }

        #endregion
    }
}
