using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Xml.Linq;
using EvlWatcher.Config;
using EvlWatcher.WCF.DTO;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace EvlWatcher.Tests.Integration
{
    [TestClass]
    public class SkipLoggedInSettingTests
    {
        private const string Rdp131 = "BlockRDPBrutersByRdpCore131";
        private const string Rdp131V6 = "BlockRDPBrutersByRdpCore131_IPV6";
        private const string Security4625 = "BlockRDPBrutersBySecurity4625";

        private static XElement TaskElement(string name, string skipValue)
        {
            var task = new XElement("Task", new XAttribute("Name", name), new XAttribute("Active", "true"),
                new XElement("Description", "d"), new XElement("LockTime", "3600"), new XElement("OnlyNew", "False"),
                new XElement("EventAge", "120"), new XElement("TriggerCount", "5"), new XElement("PermaBanCount", "3"),
                new XElement("EventPath", "Security"), new XElement("RegexBoosters", new XElement("Booster", "4625")),
                new XElement("Regex", "(x)"));
            if (skipValue != null)
                task.Add(new XElement("SkipLoggedInAddresses", skipValue));
            return task;
        }

        private static XmlTaskConfig Load(string name, string skipValue, TestLogger logger = null) =>
            XmlTaskConfig.FromXmlElement(TaskElement(name, skipValue), new object(), logger ?? new TestLogger());

        [TestMethod]
        public void MissingElementDefaultsByRuleName()
        {
            Assert.IsTrue(Load(Rdp131, null).SkipLoggedInAddresses);
            Assert.IsTrue(Load(Rdp131V6, null).SkipLoggedInAddresses);
            Assert.IsFalse(Load(Security4625, null).SkipLoggedInAddresses);
            Assert.IsTrue(XmlTaskConfig.DefaultSkipLoggedIn(Rdp131));
            Assert.IsFalse(XmlTaskConfig.DefaultSkipLoggedIn("Anything"));
        }

        [TestMethod]
        public void ElementOverridesDefault()
        {
            Assert.IsFalse(Load(Rdp131, "false").SkipLoggedInAddresses);
            Assert.IsTrue(Load(Security4625, "true").SkipLoggedInAddresses);
        }

        [TestMethod]
        public void MalformedValueFallsBackToDefaultAndWarns()
        {
            var logger = new TestLogger();
            Assert.IsTrue(Load(Rdp131, "yes", logger).SkipLoggedInAddresses);
            Assert.IsTrue(logger.Messages.Any(m => m.StartsWith("Warning") && m.Contains("SkipLoggedInAddresses")));
            Assert.IsFalse(Load(Security4625, "", new TestLogger()).SkipLoggedInAddresses);
        }

        [TestMethod]
        public void SetterWritesElement()
        {
            string folder = Path.Combine(Path.GetTempPath(), "evlwatcher-cfg-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(folder);
            string oldPath = ConfigFile.Path;
            try
            {
                ConfigFile.Path = Path.Combine(folder, "config.xml");
                XElement task = TaskElement(Security4625, null);
                new XDocument(new XElement("Config", new XElement("Global"), new XElement("Tasks", task))).Save(ConfigFile.Path);

                XmlTaskConfig cfg = XmlTaskConfig.FromXmlElement(task, new object(), new TestLogger());
                Assert.IsNull(XDocument.Load(ConfigFile.Path).Descendants("SkipLoggedInAddresses").FirstOrDefault());

                cfg.SkipLoggedInAddresses = true;
                Assert.AreEqual("True", XDocument.Load(ConfigFile.Path).Descendants("SkipLoggedInAddresses").Single().Value, "element is created");

                XElement reloadedEl = XDocument.Load(ConfigFile.Path).Descendants("Task").Single();
                Assert.IsTrue(XmlTaskConfig.FromXmlElement(reloadedEl, new object(), new TestLogger()).SkipLoggedInAddresses);

                cfg.SkipLoggedInAddresses = false;
                Assert.AreEqual("False", XDocument.Load(ConfigFile.Path).Descendants("SkipLoggedInAddresses").Single().Value, "false is written explicitly");
            }
            finally
            {
                ConfigFile.Path = oldPath;
                Directory.Delete(folder, true);
            }
        }

        [TestMethod]
        public void MapperNullKeepsValue()
        {
            var config = new TestTaskConfig { SkipLoggedInAddresses = true };
            GenericIPBlockingTaskDTO dto = RuleMapper.ToDto(config, p => true);
            Assert.AreEqual(true, dto.SkipLoggedInAddresses);

            dto.SkipLoggedInAddresses = null;
            config.SkipLoggedInAddresses = false;
            RuleMapper.Apply(dto, config);
            Assert.IsFalse(config.SkipLoggedInAddresses, "null keeps the current value");

            dto.SkipLoggedInAddresses = true;
            RuleMapper.Apply(dto, config);
            Assert.IsTrue(config.SkipLoggedInAddresses);

            dto.SkipLoggedInAddresses = false;
            RuleMapper.Apply(dto, config);
            Assert.IsFalse(config.SkipLoggedInAddresses);
        }

        [TestMethod]
        public void ShippedConfigHasSettingOnRdp131Only()
        {
            XDocument doc = XDocument.Load(ShippedConfigPath());
            List<XElement> tasks = doc.Root.Descendants("Task").ToList();
            Assert.IsTrue(tasks.Count > 0);
            foreach (XElement task in tasks)
            {
                string name = task.Attribute("Name").Value;
                Assert.IsNotNull(task.Element("SkipLoggedInAddresses"), name + " must carry the element");
                bool expected = name == Rdp131 || name == Rdp131V6;
                Assert.AreEqual(expected, XmlTaskConfig.FromXmlElement(task, new object(), new TestLogger()).SkipLoggedInAddresses, name);
            }
        }

        private static string ShippedConfigPath([CallerFilePath] string thisFile = "") =>
            Path.GetFullPath(Path.Combine(Path.GetDirectoryName(thisFile), "..", "EvlWatcher", "config.xml"));
    }
}
