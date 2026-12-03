using System;
using System.Linq;
using System.Net;
using EvlWatcher.Config;
using EvlWatcher.DTOs;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace EvlWatcher.Tests.Integration
{
    [TestClass]
    public class BanMapperTests
    {
        private static readonly IPAddress Ip = IPAddress.Parse("203.0.113.7");

        [TestMethod]
        public void MergeCombinesRules()
        {
            var a = new BanInfo { Address = Ip, BannedAt = new DateTime(2026, 1, 1, 10, 0, 0), Until = new DateTime(2026, 1, 1, 12, 0, 0), Strikes = 1, Attempts = 3, Rules = "A" };
            var b = new BanInfo { Address = Ip, BannedAt = new DateTime(2026, 1, 1, 9, 0, 0), Until = new DateTime(2026, 1, 1, 13, 0, 0), Strikes = 2, Attempts = 4, Rules = "B" };

            var merged = BanMapper.Merge(new[] { a, b });

            Assert.AreEqual(1, merged.Count);
            Assert.AreEqual(new DateTime(2026, 1, 1, 9, 0, 0), merged[0].BannedAt);
            Assert.AreEqual(new DateTime(2026, 1, 1, 13, 0, 0), merged[0].Until);
            Assert.AreEqual(2, merged[0].Strikes);
            Assert.AreEqual(7, merged[0].Attempts);
            Assert.AreEqual("A, B", merged[0].Rules);
        }

        [TestMethod]
        public void MergeKeepsSeparateAddresses()
        {
            var other = IPAddress.Parse("203.0.113.8");
            var merged = BanMapper.Merge(new[]
            {
                new BanInfo { Address = Ip, Rules = "A" },
                new BanInfo { Address = other, Rules = "A" }
            });

            Assert.AreEqual(2, merged.Count);
            Assert.IsTrue(merged.Any(m => m.Address.Equals(Ip)));
            Assert.IsTrue(merged.Any(m => m.Address.Equals(other)));
            Assert.IsNull(merged[0].Attempts);
            Assert.IsNull(merged[0].Until);
        }

        [TestMethod]
        public void ToDtoConvertsToUtc()
        {
            var local = new DateTime(2026, 6, 1, 12, 0, 0, DateTimeKind.Local);
            var dto = BanMapper.ToDto(new BanInfo { Address = Ip, BannedAt = local, Until = local.AddHours(1), Strikes = 2, Attempts = 5, Rules = "A" });

            Assert.AreEqual("203.0.113.7", dto.Address);
            Assert.AreEqual(local.ToUniversalTime(), dto.BannedSince);
            Assert.AreEqual(DateTimeKind.Utc, dto.BannedSince.Value.Kind);
            Assert.AreEqual(local.AddHours(1).ToUniversalTime(), dto.BannedUntil);
            Assert.AreEqual(2, dto.Strikes);
            Assert.AreEqual(5, dto.Attempts);
            Assert.AreEqual("A", dto.Rules);

            var empty = BanMapper.ToDto(new BanInfo { Address = Ip });
            Assert.IsNull(empty.BannedSince);
            Assert.IsNull(empty.BannedUntil);
        }

        [TestMethod]
        public void ManualBanHasNoCounts()
        {
            var now = new DateTime(2026, 1, 1, 10, 0, 0);
            var b = BanMapper.ManualBan(Ip, now);

            Assert.AreEqual(Ip, b.Address);
            Assert.AreEqual(now, b.BannedAt);
            Assert.IsNull(b.Until);
            Assert.IsNull(b.Strikes);
            Assert.IsNull(b.Attempts);
            Assert.AreEqual("manual", b.Rules);
        }
    }
}
