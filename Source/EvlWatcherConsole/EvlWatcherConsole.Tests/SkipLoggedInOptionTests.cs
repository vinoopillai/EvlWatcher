using System.Collections.Generic;
using System.Linq;
using EvlWatcher.WCF.DTO;
using EvlWatcherConsole.Rules;
using EvlWatcherConsole.ViewModel;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace EvlWatcherConsole.Tests
{
    [TestClass]
    public class SkipLoggedInOptionTests
    {
        private static GenericIPBlockingTaskDTO Rule(bool? skip) => new GenericIPBlockingTaskDTO
        {
            TaskName = "BlockRDPBrutersByRdpCore131", Description = "d", Active = true, TriggerCount = 5, EventAge = 3600,
            LockTime = 3600, PermaBanCount = 3, EventPath = new List<string> { "Security" },
            RegexBoosters = new List<string> { "131" }, Regex = "(x)", SkipLoggedInAddresses = skip
        };

        [TestMethod]
        public void LoadsAndSavesSkipLoggedIn()
        {
            var client = new FakeRuleClient();
            var e = new RuleEditorViewModel(client, Rule(true), false, _ => { });
            Assert.IsTrue(e.SkipLoggedInAddresses);
            Assert.IsFalse(e.IsDirty);

            e.Description = "changed";
            e.SaveCommand.Execute(null);
            Assert.AreEqual(true, client.Saved.Single().Rule.SkipLoggedInAddresses);
        }

        [TestMethod]
        public void ChangingSkipMarksDirty()
        {
            var e = new RuleEditorViewModel(new FakeRuleClient(), Rule(false), false, _ => { });
            Assert.IsFalse(e.IsDirty);
            e.SkipLoggedInAddresses = true;
            Assert.IsTrue(e.IsDirty);
            e.SkipLoggedInAddresses = false;
            Assert.IsFalse(e.IsDirty);
        }

        [TestMethod]
        public void MissingValueLoadsAsOffAndIsNotDirty()
        {
            var client = new FakeRuleClient();
            var e = new RuleEditorViewModel(client, Rule(null), false, _ => { });
            Assert.IsFalse(e.SkipLoggedInAddresses);
            Assert.IsFalse(e.IsDirty);
            e.Description = "changed";
            e.SaveCommand.Execute(null);
            Assert.AreEqual(false, client.Saved.Single().Rule.SkipLoggedInAddresses);
        }

        [TestMethod]
        public void WizardLeavesSkipOff()
        {
            var client = new FakeRuleClient();
            var e = new RuleEditorViewModel(client, Rule(null), true, _ => { });
            Assert.IsFalse(e.SkipLoggedInAddresses);
            Assert.IsFalse(e.ShowSkipLoggedInOption);
            e.Name = "NewRule";
            e.SaveCommand.Execute(null);
            Assert.AreEqual(false, client.Saved.Single().Rule.SkipLoggedInAddresses);
        }

        [TestMethod]
        public void ExistingRuleShowsTheOption()
        {
            Assert.IsTrue(new RuleEditorViewModel(new FakeRuleClient(), Rule(true), false, _ => { }).ShowSkipLoggedInOption);
        }

        [TestMethod]
        public void DiscardRestoresTheValue()
        {
            var e = new RuleEditorViewModel(new FakeRuleClient(), Rule(true), false, _ => { });
            e.SkipLoggedInAddresses = false;
            e.DiscardCommand.Execute(null);
            Assert.IsTrue(e.SkipLoggedInAddresses);
        }
    }
}
