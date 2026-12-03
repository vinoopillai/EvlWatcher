using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Diagnostics.Eventing.Reader;
using EvlWatcher.DTOs;
using EvlWatcher.Tasks;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace EvlWatcher.Tests.Integration
{
    internal static class LogonSamples
    {
        public static string Logon4624(string ip, int logonType, string user = "alice", string sid = "S-1-5-21-1-2-3-1001", int eventId = 4624)
        {
            return "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
                + "<System><Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>" + eventId + "</EventID><Channel>Security</Channel></System>"
                + "<EventData>"
                + "<Data Name='SubjectUserSid'>S-1-5-18</Data>"
                + "<Data Name='TargetUserSid'>" + sid + "</Data>"
                + "<Data Name='TargetUserName'>" + user + "</Data>"
                + "<Data Name='TargetDomainName'>HOST</Data>"
                + "<Data Name='LogonType'>" + logonType + "</Data>"
                + "<Data Name='WorkstationName'>HOST</Data>"
                + "<Data Name='IpAddress'>" + ip + "</Data>"
                + "<Data Name='IpPort'>0</Data>"
                + "</EventData></Event>";
        }
    }

    [TestClass]
    public class SuccessfulLogonTests
    {
        private const string Ip = "117.217.59.240";

        [TestMethod]
        public void KeepsRdpLogonTypes()
        {
            foreach (int t in new[] { 10, 7 })
            {
                Assert.IsTrue(SuccessfulLogonParser.TryGetAddress(LogonSamples.Logon4624(Ip, t), out IPAddress? a));
                Assert.AreEqual(IPAddress.Parse(Ip), a);
            }
        }

        [TestMethod]
        public void DropsOtherLogonTypes()
        {
            foreach (int t in new[] { 2, 3, 5 })
                Assert.IsFalse(SuccessfulLogonParser.TryGetAddress(LogonSamples.Logon4624(Ip, t), out _));
        }

        [TestMethod]
        public void DropsAnonymousAndNullSid()
        {
            Assert.IsFalse(SuccessfulLogonParser.TryGetAddress(LogonSamples.Logon4624(Ip, 10, user: "ANONYMOUS LOGON"), out _));
            Assert.IsFalse(SuccessfulLogonParser.TryGetAddress(LogonSamples.Logon4624(Ip, 10, sid: "S-1-5-7"), out _));
            Assert.IsFalse(SuccessfulLogonParser.TryGetAddress(LogonSamples.Logon4624(Ip, 10, sid: "S-1-0-0"), out _));
        }

        [TestMethod]
        public void DropsMissingOrLocalAddress()
        {
            Assert.IsFalse(SuccessfulLogonParser.TryGetAddress(LogonSamples.Logon4624("-", 10), out _));
            Assert.IsFalse(SuccessfulLogonParser.TryGetAddress(LogonSamples.Logon4624("127.0.0.1", 10), out _));
            Assert.IsFalse(SuccessfulLogonParser.TryGetAddress(LogonSamples.Logon4624("::1", 10), out _));
            Assert.IsTrue(SuccessfulLogonParser.TryGetAddress(LogonSamples.Logon4624("10.255.255.20", 10), out _));
        }

        [TestMethod]
        public void NormalisesMappedIPv6()
        {
            Assert.IsTrue(SuccessfulLogonParser.TryGetAddress(LogonSamples.Logon4624("::ffff:" + Ip, 10), out IPAddress? a));
            Assert.AreEqual(IPAddress.Parse(Ip), a);
        }

        [TestMethod]
        public void DropsOtherEventIds()
        {
            Assert.IsFalse(SuccessfulLogonParser.TryGetAddress(LogonSamples.Logon4624(Ip, 10, eventId: 4625), out _));
        }

        [TestMethod]
        public void CollectKeepsLatestPerAddress()
        {
            DateTime t = new DateTime(2026, 12, 3, 10, 0, 0);
            var events = new List<ExtractedEventRecord>
            {
                new ExtractedEventRecord { TimeCreated = t, Xml = LogonSamples.Logon4624(Ip, 10) },
                new ExtractedEventRecord { TimeCreated = t.AddMinutes(5), Xml = LogonSamples.Logon4624(Ip, 10) },
                new ExtractedEventRecord { TimeCreated = t, Xml = LogonSamples.Logon4624("203.0.113.9", 7) },
            };
            Dictionary<IPAddress, DateTime> r = SuccessfulLogonParser.Collect(events);
            Assert.AreEqual(2, r.Count);
            Assert.AreEqual(t.AddMinutes(5), r[IPAddress.Parse(Ip)]);
        }

        [TestMethod]
        public void BuildQueryFiltersEventAndLogonType()
        {
            Assert.AreEqual(
                "*[System[EventID=4624] and EventData[Data[@Name='LogonType']='10' or Data[@Name='LogonType']='7']]",
                SuccessfulLogonReader.BuildQuery());
        }

        [TestMethod]
        public void ReaderStopsAtFirstEventOlderThanLookback()
        {
            var logger = new TestLogger();
            var reader = new SuccessfulLogonReader(logger, q => RecentThenOldThenThrow());
            Dictionary<IPAddress, DateTime> r = reader.Read();
            Assert.AreEqual(1, r.Count);
            Assert.IsTrue(r.ContainsKey(IPAddress.Parse(Ip)));
            Assert.AreEqual(0, logger.Messages.Count);
        }

        private static IEnumerable<ExtractedEventRecord> RecentThenOldThenThrow()
        {
            yield return new ExtractedEventRecord { TimeCreated = DateTime.Now.AddMinutes(-5), Xml = LogonSamples.Logon4624(Ip, 10) };
            yield return new ExtractedEventRecord { TimeCreated = DateTime.Now.AddHours(-25), Xml = LogonSamples.Logon4624("203.0.113.9", 7) };
            throw new UnauthorizedAccessException();
        }

        [TestMethod]
        public void ReaderReturnsEmptyOnMissingLog()
        {
            var logger = new TestLogger();
            var reader = new SuccessfulLogonReader(logger, q => throw new EventLogNotFoundException("Security"));
            Assert.AreEqual(0, reader.Read().Count);
            Assert.AreEqual(0, reader.Read().Count);
            Assert.AreEqual(1, logger.Messages.Count(m => m.StartsWith("Warning")));
        }

        [TestMethod]
        public void ReaderCatchesExceptionsThrownWhileEnumerating()
        {
            var logger = new TestLogger();
            var reader = new SuccessfulLogonReader(logger, q => ThrowingAfterOne());
            Assert.AreEqual(0, reader.Read().Count);
            Assert.AreEqual(1, logger.Messages.Count(m => m.StartsWith("Warning")));
        }

        private static IEnumerable<ExtractedEventRecord> ThrowingAfterOne()
        {
            yield return new ExtractedEventRecord { TimeCreated = DateTime.Now, Xml = LogonSamples.Logon4624(Ip, 10) };
            throw new UnauthorizedAccessException();
        }

        [TestMethod]
        public void ReaderCollectsFromFunc()
        {
            string? usedQuery = null;
            var reader = new SuccessfulLogonReader(new TestLogger(), q =>
            {
                usedQuery = q;
                return new[]
                {
                    new ExtractedEventRecord { TimeCreated = DateTime.Now, Xml = LogonSamples.Logon4624(Ip, 10) },
                    new ExtractedEventRecord { TimeCreated = DateTime.Now, Xml = LogonSamples.Logon4624("203.0.113.9", 7) },
                };
            });
            Assert.AreEqual(2, reader.Read().Count);
            Assert.AreEqual(SuccessfulLogonReader.BuildQuery(), usedQuery);
        }
    }
}
