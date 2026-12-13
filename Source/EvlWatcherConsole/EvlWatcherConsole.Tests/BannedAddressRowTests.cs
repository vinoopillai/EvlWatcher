using System;
using System.Collections.ObjectModel;
using System.Globalization;
using System.Linq;
using System.Net;
using EvlWatcher.WCF.DTO;
using EvlWatcherConsole.ViewModel;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace EvlWatcherConsole.Tests
{
    [TestClass]
    public class BannedAddressRowTests
    {
        private static BannedAddressRow Row(string address, int? strikes)
        {
            return BannedAddressRow.FromDto(new BannedAddressDTO { Address = address, Strikes = strikes }, false);
        }

        [TestMethod]
        public void FromDtoConvertsToLocalAndFormats()
        {
            var utc = new DateTime(2026, 12, 3, 9, 40, 0, DateTimeKind.Utc);
            var row = BannedAddressRow.FromDto(new BannedAddressDTO
            {
                Address = "203.0.113.7", BannedSince = utc, Strikes = 2, Attempts = 9, Rules = "RdpCore131"
            }, true);

            Assert.AreEqual(IPAddress.Parse("203.0.113.7"), row.Address);
            Assert.AreEqual(utc.ToLocalTime(), row.BannedSince);
            Assert.AreEqual(utc.ToLocalTime().ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture), row.BannedSinceText);
            Assert.AreEqual("2", row.StrikesText);
            Assert.AreEqual("9", row.AttemptsText);
            Assert.AreEqual("RdpCore131", row.RulesText);
            Assert.IsTrue(row.IsPermanent);
        }

        [TestMethod]
        public void MissingValuesShowUnknownOrDash()
        {
            var dto = new BannedAddressDTO { Address = "203.0.113.7" };
            var permanent = BannedAddressRow.FromDto(dto, true);
            Assert.AreEqual("unknown", permanent.BannedSinceText);
            Assert.AreEqual("unknown", permanent.StrikesText);
            Assert.AreEqual("unknown", permanent.AttemptsText);
            Assert.AreEqual("unknown", permanent.RulesText);

            var temporary = BannedAddressRow.FromDto(dto, false);
            Assert.AreEqual("–", temporary.BannedSinceText);
            Assert.AreEqual("–", temporary.BannedUntilText);
            Assert.AreEqual("–", temporary.StrikesText);
            Assert.AreEqual("–", temporary.AttemptsText);
            Assert.AreEqual("–", temporary.RulesText);
        }

        [TestMethod]
        public void FormatUntilTimeOnlyWhenToday()
        {
            var now = new DateTime(2026, 12, 3, 15, 0, 0);
            Assert.AreEqual("16:11", BannedAddressRow.FormatUntil(new DateTime(2026, 12, 3, 16, 11, 0), now));
            Assert.AreEqual("2026-12-04 01:00", BannedAddressRow.FormatUntil(new DateTime(2026, 12, 4, 1, 0, 0), now));
            Assert.AreEqual("–", BannedAddressRow.FormatUntil(null, now));
        }

        [TestMethod]
        public void SyncRemovesAndUpdatesInPlace()
        {
            var a = Row("203.0.113.1", 1);
            var b = Row("203.0.113.2", 1);
            var target = new ObservableCollection<BannedAddressRow> { a, b };
            var changed = new System.Collections.Generic.List<string>();
            a.PropertyChanged += (s, e) => changed.Add(e.PropertyName);

            BannedAddressRow.Sync(target, new[] { Row("203.0.113.1", 2), Row("203.0.113.3", 1) });

            CollectionAssert.AreEqual(new[] { "203.0.113.1", "203.0.113.3" }, target.Select(r => r.ToString()).ToArray());
            Assert.AreSame(a, target[0]);
            Assert.AreEqual(2, a.Strikes);
            Assert.AreEqual("2", a.StrikesText);
            CollectionAssert.Contains(changed, nameof(BannedAddressRow.StrikesText));
        }

        [TestMethod]
        public void SyncRenotifiesUntilText()
        {
            var a = Row("203.0.113.1", 1);
            var target = new ObservableCollection<BannedAddressRow> { a };
            var changed = new System.Collections.Generic.List<string>();
            a.PropertyChanged += (s, e) => changed.Add(e.PropertyName);

            BannedAddressRow.Sync(target, new[] { Row("203.0.113.1", 1) });

            CollectionAssert.Contains(changed, nameof(BannedAddressRow.BannedUntilText));
        }

        [TestMethod]
        public void PermanentRowsSayNeverAndShowTheirType()
        {
            var until = DateTime.UtcNow.AddHours(1);
            var permanent = BannedAddressRow.FromDto(new BannedAddressDTO { Address = "203.0.113.7", BannedUntil = until }, true);
            var temporary = BannedAddressRow.FromDto(new BannedAddressDTO { Address = "203.0.113.8" }, false);

            Assert.AreEqual("Never", permanent.BannedUntilText);
            Assert.AreEqual("Permanent", permanent.KindText);
            Assert.AreEqual("Temporary", temporary.KindText);
        }

        [TestMethod]
        public void MergeKeepsInstancesAndSourceOrder()
        {
            var t1 = Row("203.0.113.1", 1);
            var t2 = Row("203.0.113.2", 1);
            var p1 = BannedAddressRow.FromDto(new BannedAddressDTO { Address = "203.0.113.9" }, true);
            var target = new ObservableCollection<BannedAddressRow>();

            BannedAddressRow.Merge(target, new[] { t1 }, new[] { p1 });
            CollectionAssert.AreEqual(new[] { t1, p1 }, target);

            // a new temporary ban goes before the permanent ones; a lifted one disappears
            BannedAddressRow.Merge(target, new[] { t2 }, new[] { p1 });
            CollectionAssert.AreEqual(new[] { t2, p1 }, target);
            Assert.AreSame(p1, target[1]);

            // the same address may be both temporarily and permanently banned for a moment: both rows stay
            var p2 = BannedAddressRow.FromDto(new BannedAddressDTO { Address = "203.0.113.2" }, true);
            BannedAddressRow.Merge(target, new[] { t2 }, new[] { p1, p2 });
            CollectionAssert.AreEqual(new[] { t2, p1, p2 }, target);

            BannedAddressRow.Merge(target, new BannedAddressRow[0], new BannedAddressRow[0]);
            Assert.AreEqual(0, target.Count);
        }

        [TestMethod]
        public void RowToStringIsAddress()
        {
            Assert.AreEqual("203.0.113.7", Row("203.0.113.7", null).ToString());
        }
    }
}
