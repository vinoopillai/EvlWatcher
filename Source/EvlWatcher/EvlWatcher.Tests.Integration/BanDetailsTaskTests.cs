using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using EvlWatcher.DTOs;
using EvlWatcher.Tasks;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace EvlWatcher.Tests.Integration
{
    [TestClass]
    public class BanDetailsTaskTests
    {
        private const string Source = "203.0.113.7";
        private static readonly IPAddress SourceIp = IPAddress.Parse(Source);

        private static GenericIPBlockingTask NewTask()
        {
            return GenericIPBlockingTask.FromConfiguration(new TestTaskConfig(), new TestLogger());
        }

        private static List<ExtractedEventRecord> Failures(string ip, int count) =>
            Enumerable.Range(0, count).Select(i => new ExtractedEventRecord
            {
                TimeCreated = DateTime.Now.AddSeconds(-i),
                Xml = "<Event><System><EventID>4625</EventID></System><EventData><Data Name='TargetUserName'>administrator</Data>" +
                      "<Data Name='IpAddress'>" + ip + "</Data><Data Name='IpPort'>0</Data></EventData></Event>"
            }).ToList();

        private static void LogonAt(GenericIPBlockingTask t, DateTime when)
        {
            t.SkipLoggedInAddresses = true;
            t.SuccessfulLogons = new Dictionary<IPAddress, DateTime> { { SourceIp, when } };
        }

        [TestMethod]
        public void SkipsOnlyWithinLookback()
        {
            GenericIPBlockingTask recent = NewTask();
            LogonAt(recent, DateTime.Now - TimeSpan.FromHours(24) + TimeSpan.FromMinutes(1));
            recent.ProvideEvents(Failures(Source, 5));
            Assert.AreEqual(0, recent.GetTempBanVictims().Count);

            GenericIPBlockingTask old = NewTask();
            LogonAt(old, DateTime.Now - TimeSpan.FromHours(24) - TimeSpan.FromMinutes(1));
            old.ProvideEvents(Failures(Source, 5));
            CollectionAssert.Contains(old.GetTempBanVictims(), SourceIp);
        }

        [TestMethod]
        public void SkipOffStillCounts()
        {
            GenericIPBlockingTask t = NewTask();
            LogonAt(t, DateTime.Now);
            t.SkipLoggedInAddresses = false;
            t.ProvideEvents(Failures(Source, 5));
            CollectionAssert.Contains(t.GetTempBanVictims(), SourceIp);
        }

        [TestMethod]
        public void SkipMatchesIPv4MappedAddress()
        {
            GenericIPBlockingTask t = NewTask();
            t.SkipLoggedInAddresses = true;
            t.SuccessfulLogons = new Dictionary<IPAddress, DateTime> { { SourceIp, DateTime.Now } };
            t.Regex = new System.Text.RegularExpressions.Regex("<Data Name=.IpAddress.>([^<]+)<");
            t.ProvideEvents(Failures("::ffff:" + Source, 5));
            Assert.AreEqual(0, t.GetTempBanVictims().Count);
        }

        [TestMethod]
        public void AttemptsAccumulateAcrossStrikes()
        {
            GenericIPBlockingTask t = NewTask();
            t.LockTime = 0;
            for (int i = 0; i < 3; i++)
            {
                t.GetTempBanVictims(); // lifts the expired ban
                t.ProvideEvents(Failures(Source, 5));
                if (i < 2)
                {
                    BanInfo info = t.GetBanDetails().Single();
                    Assert.AreEqual(i + 1, info.Strikes);
                    Assert.AreEqual(5 * (i + 1), info.Attempts);
                }
            }

            List<BanInfo> perma = t.GetPermaBanVictimsWithDetails();
            BanInfo p = perma.Single();
            Assert.AreEqual(SourceIp, p.Address);
            Assert.AreEqual(3, p.Strikes);
            Assert.AreEqual(15, p.Attempts);
            Assert.AreEqual("BlockRDPBrutersBySecurity4625", p.Rules);
            Assert.IsNull(p.Until);
            Assert.IsNotNull(p.BannedAt);
            Assert.AreEqual(0, t.GetPermaBanVictimsWithDetails().Count, "perma victims are reported once");
        }

        [TestMethod]
        public void BanDetailsReportUntil()
        {
            GenericIPBlockingTask t = NewTask();
            t.LockTime = 600;
            t.ProvideEvents(Failures(Source, 5));

            BanInfo info = t.GetBanDetails().Single();
            Assert.AreEqual(SourceIp, info.Address);
            Assert.AreEqual(info.BannedAt.Value.AddSeconds(600), info.Until);
            Assert.AreEqual(1, info.Strikes);
            Assert.AreEqual(5, info.Attempts);
            Assert.AreEqual("BlockRDPBrutersBySecurity4625", info.Rules);
        }

        [TestMethod]
        public void CarryOverKeepsAttempts()
        {
            GenericIPBlockingTask old = NewTask();
            old.ProvideEvents(Failures(Source, 5));

            GenericIPBlockingTask fresh = NewTask();
            fresh.CarryOverStateFrom(old);

            BanInfo info = fresh.GetBanDetails().Single();
            Assert.AreEqual(5, info.Attempts);
            Assert.AreEqual(1, info.Strikes);
        }

        [TestMethod]
        public void ForgetClearsAttempts()
        {
            GenericIPBlockingTask t = NewTask();
            t.ProvideEvents(Failures(Source, 5));
            t.Forget(SourceIp);
            Assert.AreEqual(0, t.GetBanDetails().Count);

            // a new ban after forgetting starts counting from zero
            List<ExtractedEventRecord> later = Failures(Source, 5);
            foreach (ExtractedEventRecord e in later)
                e.TimeCreated = e.TimeCreated.AddMinutes(1);
            t.ProvideEvents(later);
            BanInfo info = t.GetBanDetails().Single();
            Assert.AreEqual(5, info.Attempts);
            Assert.AreEqual(1, info.Strikes);
        }
    }
}
