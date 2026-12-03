using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Xml;
using System.Xml.Linq;
using EvlWatcher.DTOs;

namespace EvlWatcher.Tasks
{
    /// <summary>
    /// Recognises successful remote logons (Security 4624, logon type 10 or 7) and the address they came from.
    /// </summary>
    internal static class SuccessfulLogonParser
    {
        #region Public Methods

        /// <summary>True only for a 4624 event of logon type 10/7, for a real user, from a non-local address.</summary>
        public static bool TryGetAddress(string eventXml, out IPAddress address)
        {
            address = null;
            if (string.IsNullOrEmpty(eventXml))
                return false;

            XDocument doc;
            try
            {
                doc = XDocument.Parse(eventXml);
            }
            catch (XmlException)
            {
                return false;
            }

            XElement eventId = doc.Descendants().FirstOrDefault(e => e.Name.LocalName == "EventID");
            if (eventId == null || eventId.Value.Trim() != "4624")
                return false;

            string logonType = GetData(doc, "LogonType");
            if (logonType != "10" && logonType != "7")
                return false;

            string user = GetData(doc, "TargetUserName");
            string sid = GetData(doc, "TargetUserSid");
            if (string.Equals(user, "ANONYMOUS LOGON", StringComparison.OrdinalIgnoreCase) || sid == "S-1-5-7" || sid == "S-1-0-0")
                return false;

            IPAddress parsed;
            if (!IPAddress.TryParse(GetData(doc, "IpAddress"), out parsed))
                return false;
            if (parsed.IsIPv4MappedToIPv6)
                parsed = parsed.MapToIPv4();
            if (GenericIPBlockingTask.IsOwnAddress(parsed))
                return false;

            address = parsed;
            return true;
        }

        /// <summary>Latest <see cref="ExtractedEventRecord.TimeCreated"/> per address, over the successful logons in <paramref name="events"/>.</summary>
        public static Dictionary<IPAddress, DateTime> Collect(IEnumerable<ExtractedEventRecord> events)
        {
            Dictionary<IPAddress, DateTime> result = new Dictionary<IPAddress, DateTime>();
            foreach (ExtractedEventRecord record in events)
            {
                IPAddress address;
                if (!TryGetAddress(record.Xml, out address))
                    continue;
                DateTime existing;
                if (!result.TryGetValue(address, out existing) || record.TimeCreated > existing)
                    result[address] = record.TimeCreated;
            }
            return result;
        }

        #endregion

        #region Private Methods

        private static string GetData(XDocument doc, string name)
        {
            XElement element = doc.Descendants().FirstOrDefault(e => e.Name.LocalName == "Data" && (string)e.Attribute("Name") == name);
            return element == null ? string.Empty : element.Value.Trim();
        }

        #endregion
    }
}
