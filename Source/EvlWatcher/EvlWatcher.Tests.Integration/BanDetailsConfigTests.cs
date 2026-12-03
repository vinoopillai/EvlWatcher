using System;
using System.IO;
using System.Linq;
using System.Net;
using System.Xml.Linq;
using EvlWatcher.Config;
using EvlWatcher.DTOs;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace EvlWatcher.Tests.Integration
{
    [TestClass]
    public class BanDetailsConfigTests
    {
        private string _folder;
        private string _oldPath;

        [TestInitialize]
        public void Setup()
        {
            _folder = Path.Combine(Path.GetTempPath(), "evlwatcher-cfg-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(_folder);
            _oldPath = ConfigFile.Path;
            ConfigFile.Path = Path.Combine(_folder, "config.xml");
        }

        [TestCleanup]
        public void Cleanup()
        {
            ConfigFile.Path = _oldPath;
            Directory.Delete(_folder, true);
        }

        private static void WriteConfig(XElement banlistAndMore)
        {
            var global = new XElement("Global", new XElement("LogLevel", "Info"), new XElement("ConsoleBacklog", "100"),
                                      new XElement("CheckInterval", "30"), new XElement("WhiteList", "10.0.0.*;"));
            if (banlistAndMore != null)
                global.Add(banlistAndMore.Elements());
            new XDocument(new XElement("Config", global, new XElement("Tasks"))).Save(ConfigFile.Path);
        }

        private static XmlServiceConfiguration Loaded()
        {
            var config = new XmlServiceConfiguration(new TestLogger());
            config.Load();
            return config;
        }

        private static XElement Global() => XDocument.Load(ConfigFile.Path).Root!.Element("Global")!;

        [TestMethod]
        public void RoundTripsDetails()
        {
            WriteConfig(new XElement("x", new XElement("Banlist", "")));
            var config = Loaded();
            var since = new DateTime(2026, 11, 20, 14, 30, 0, DateTimeKind.Local);

            Assert.IsTrue(config.AddBlackListAddress(IPAddress.Parse("1.2.3.4"),
                new BanInfo { BannedAt = since, Strikes = 3, Attempts = 17, Rules = "BlockRDP", Until = DateTime.Now.AddDays(1) }));

            var stored = Global().Element("BanDetails")!.Element("Ban")!;
            Assert.IsTrue(stored.Attribute("Since")!.Value.EndsWith("Z"), stored.Attribute("Since")!.Value);
            Assert.AreEqual("1.2.3.4;", Global().Element("Banlist")!.Value);
            Assert.IsNull(stored.Attribute("Until"));

            var details = Loaded().PermanentBanDetails;
            Assert.AreEqual(1, details.Count);
            Assert.AreEqual(IPAddress.Parse("1.2.3.4"), details[0].Address);
            Assert.AreEqual(since, details[0].BannedAt);
            Assert.AreEqual(3, details[0].Strikes);
            Assert.AreEqual(17, details[0].Attempts);
            Assert.AreEqual("BlockRDP", details[0].Rules);
            Assert.IsNull(details[0].Until);
        }

        [TestMethod]
        public void BanlistWithoutDetailsLoads()
        {
            WriteConfig(new XElement("x", new XElement("Banlist", "1.1.1.1;2.2.2.2;")));
            var config = Loaded();

            Assert.AreEqual(0, config.PermanentBanDetails.Count);
            Assert.AreEqual(2, config.BlacklistAddresses.Count());
        }

        [TestMethod]
        public void RemoveDropsDetail()
        {
            WriteConfig(new XElement("x", new XElement("Banlist", "")));
            var config = Loaded();
            config.AddBlackListAddress(IPAddress.Parse("1.2.3.4"), new BanInfo { Strikes = 1 });
            config.AddBlackListAddress(IPAddress.Parse("5.6.7.8"), new BanInfo { Strikes = 2 });

            Assert.IsTrue(config.RemoveBlackListAddress(IPAddress.Parse("1.2.3.4")));

            var bans = Global().Element("BanDetails")!.Elements("Ban").ToList();
            Assert.AreEqual(1, bans.Count);
            Assert.AreEqual("5.6.7.8", bans[0].Attribute("Address")!.Value);
            Assert.AreEqual("5.6.7.8;", Global().Element("Banlist")!.Value);
            Assert.AreEqual(1, config.PermanentBanDetails.Count);
        }

        [TestMethod]
        public void OrphanDetailDroppedOnNextWrite()
        {
            WriteConfig(new XElement("x", new XElement("Banlist", "1.1.1.1;"),
                new XElement("BanDetails",
                    new XElement("Ban", new XAttribute("Address", "1.1.1.1"), new XAttribute("Strikes", "2")),
                    new XElement("Ban", new XAttribute("Address", "9.9.9.9"), new XAttribute("Strikes", "5")))));
            var config = Loaded();

            Assert.AreEqual(1, config.PermanentBanDetails.Count, "orphan not returned");

            config.AddBlackListAddress(IPAddress.Parse("3.3.3.3"), null);

            var bans = Global().Element("BanDetails")!.Elements("Ban").ToList();
            Assert.AreEqual(1, bans.Count);
            Assert.AreEqual("1.1.1.1", bans[0].Attribute("Address")!.Value);
        }

        [TestMethod]
        public void ReAddWithoutDetailsDoesNotReuseOrphan()
        {
            WriteConfig(new XElement("x", new XElement("Banlist", "1.1.1.1;"),
                new XElement("BanDetails",
                    new XElement("Ban", new XAttribute("Address", "9.9.9.9"), new XAttribute("Strikes", "5"), new XAttribute("Rule", "Old")))));
            var config = Loaded();

            Assert.IsTrue(config.AddBlackListAddress(IPAddress.Parse("9.9.9.9"), null));

            Assert.IsFalse(config.PermanentBanDetails.Any(b => b.Address.Equals(IPAddress.Parse("9.9.9.9"))));
            var details = Global().Element("BanDetails");
            Assert.IsFalse(details != null && details.Elements("Ban").Any(b => b.Attribute("Address")!.Value == "9.9.9.9"));
        }

        [TestMethod]
        public void MalformedBanDetailIsIgnoredNotFatal()
        {
            WriteConfig(new XElement("x", new XElement("Banlist", "1.1.1.1;"),
                new XElement("BanDetails",
                    new XElement("Ban", new XAttribute("Address", "1.1.1.1"), new XAttribute("Since", "x"), new XAttribute("Strikes", "y"),
                                 new XAttribute("Attempts", "4"), new XAttribute("Rule", "R")))));

            var config = Loaded();

            var details = config.PermanentBanDetails;
            Assert.AreEqual(1, details.Count);
            Assert.IsNull(details[0].BannedAt);
            Assert.IsNull(details[0].Strikes);
            Assert.AreEqual(4, details[0].Attempts);
            Assert.AreEqual("R", details[0].Rules);
            Assert.AreEqual(1, config.BlacklistAddresses.Count());
        }

        [TestMethod]
        public void ReloadWithoutBanlistKeepsDetails()
        {
            WriteConfig(new XElement("x", new XElement("Banlist", "1.1.1.1;"),
                new XElement("BanDetails",
                    new XElement("Ban", new XAttribute("Address", "1.1.1.1"), new XAttribute("Strikes", "2"), new XAttribute("Rule", "R")))));
            var config = Loaded();
            Assert.AreEqual(1, config.PermanentBanDetails.Count);

            WriteConfig(new XElement("x"));
            config.Load();

            Assert.AreEqual(1, config.BlacklistAddresses.Count());
            Assert.AreEqual(1, config.PermanentBanDetails.Count);
            Assert.AreEqual("R", config.PermanentBanDetails[0].Rules);
        }

        [TestMethod]
        public void OlderLayoutUntouched()
        {
            WriteConfig(new XElement("x", new XElement("Banlist", "1.1.1.1;")));
            var config = Loaded();

            config.AddBlackListAddress(IPAddress.Parse("2.2.2.2"));

            Assert.AreEqual("10.0.0.*;", Global().Element("WhiteList")!.Value);
            Assert.AreEqual("1.1.1.1;2.2.2.2;", Global().Element("Banlist")!.Value);
            Assert.IsNull(Global().Element("BanDetails"), "no details given, no element written");
        }

        [TestMethod]
        public void DetailsReturnedAreCopies()
        {
            WriteConfig(new XElement("x", new XElement("Banlist", "")));
            var config = Loaded();
            config.AddBlackListAddress(IPAddress.Parse("1.2.3.4"), new BanInfo { Strikes = 1 });

            config.PermanentBanDetails[0].Strikes = 99;

            Assert.AreEqual(1, config.PermanentBanDetails[0].Strikes);
        }
    }
}
